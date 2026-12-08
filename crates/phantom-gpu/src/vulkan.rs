//! Blind rotation as a Vulkan compute shader.
//!
//! All `unsafe` code is here. Two rules keep it sound: everything created
//! from a [`Context`] is destroyed only when the context is dropped, and host
//! code touches mapped buffers only while no commands are running, which
//! [`Context::submit`] ensures by waiting.

use std::ffi::CStr;

use ash::{vk, Device, Entry, Instance};
use phantom_lattice::rgsw::{BlindRotationContribution, RotationJob};

use crate::tables::Tables;
use crate::{GpuError, Result};

/// Invocations per workgroup, as in the shaders.
const WORKGROUP_SIZE: u32 = 256;

/// SIMD width requested where the driver lets us choose. Wider makes Intel's
/// compiler spill registers.
const SUBGROUP_SIZE: u32 = 16;

/// Keys are uploaded in pieces of this size, to not need twice their memory.
const STAGING_BYTES: u64 = 8 << 20;

/// Nanoseconds after which a batch counts as failed.
const TIMEOUT: u64 = 60_000_000_000;

const BUFFERS: usize = 7;

/// A key on a GPU, ready to rotate batches.
pub struct Rotator {
    context: Context,
    pipeline: vk::Pipeline,
    layout: vk::PipelineLayout,
    descriptors: vk::DescriptorSet,
    accumulators: Mapped,
    exponents: Mapped,
    degree: usize,
    dimension: usize,
    /// LWE coefficients handled per dispatch, to keep each one short.
    coefficients_per_dispatch: u32,
}

impl Rotator {
    pub fn new(
        tables: &Tables,
        key: &[BlindRotationContribution],
        max_batch: usize,
    ) -> Result<Self> {
        let key_bytes = key.iter().map(|c| size_of_val(c.rows()) as u64).sum();
        let poly_bytes = (tables.degree * size_of::<u64>()) as u64;
        let mut context = Context::new(poly_bytes as u32, key_bytes)?;

        // Transforming two polynomials at a time needs fewer barriers.
        let two_fit = 2 * poly_bytes <= u64::from(context.limits.max_compute_shared_memory_size);
        let polys = if two_fit { 2 } else { 1 };

        let batch_bytes = max_batch as u64 * 2 * poly_bytes;
        let accumulators = context.mapped_buffer(batch_bytes)?;
        let exponents =
            context.mapped_buffer((max_batch * tables.dimension * size_of::<u32>()) as u64)?;
        let key = context.key_buffer(key, key_bytes, tables)?;
        let mut table = |values: &[u32]| -> Result<vk::Buffer> {
            let mut buffer = context.mapped_buffer(size_of_val(values) as u64)?;
            buffer.write(0, values);
            Ok(buffer.buffer)
        };
        let roots = table(&tables.roots)?;
        let inverse_roots = table(&tables.inverse_roots)?;
        let powers = table(&tables.powers)?;
        let one_pass = polys == 2 * tables.levels;
        let sums = context.buffer(
            if one_pass { 8 } else { batch_bytes },
            vk::BufferUsageFlags::STORAGE_BUFFER,
            &[vk::MemoryPropertyFlags::DEVICE_LOCAL],
        )?;

        let mut constants = vec![
            tables.degree.trailing_zeros(),
            tables.levels as u32,
            tables.base_log,
            polys as u32,
            tables.dimension as u32,
            tables.contributions as u32,
        ];
        constants.extend(&tables.constants);
        let (pipeline, layout, descriptors) = context.pipeline(
            tables.shader,
            &constants,
            [
                accumulators.buffer,
                key,
                exponents.buffer,
                roots,
                inverse_roots,
                powers,
                sums.0,
            ],
        )?;

        let work = tables.levels * tables.contributions * (tables.degree / 2048);
        Ok(Self {
            context,
            pipeline,
            layout,
            descriptors,
            accumulators,
            exponents,
            degree: tables.degree,
            dimension: tables.dimension,
            coefficients_per_dispatch: (16 / work).max(1) as u32,
        })
    }

    pub fn device(&self) -> &str {
        &self.context.name
    }

    /// Runs up to `max_batch` jobs.
    pub fn run(&mut self, jobs: &[&RotationJob]) -> Result<Vec<[Vec<u64>; 2]>> {
        let n = self.degree;
        for (i, job) in jobs.iter().enumerate() {
            assert_eq!(job.exponents.len(), self.dimension);
            self.exponents.write(i * self.dimension, &job.exponents);
            for (c, component) in job.accumulator.iter().enumerate() {
                assert_eq!(component.len(), n);
                self.accumulators.write((2 * i + c) * n, component);
            }
        }

        let (pipeline, layout, descriptors) = (self.pipeline, self.layout, self.descriptors);
        let (total, step) = (self.dimension as u32, self.coefficients_per_dispatch);
        self.context.submit(|device, commands| {
            let compute = vk::PipelineBindPoint::COMPUTE;
            let barrier = vk::MemoryBarrier::default()
                .src_access_mask(vk::AccessFlags::SHADER_WRITE)
                .dst_access_mask(vk::AccessFlags::SHADER_READ | vk::AccessFlags::SHADER_WRITE);
            // SAFETY: all handles belong to this context, and the descriptors
            // cover `max_batch` ciphertexts, which the writes above checked.
            unsafe {
                device.cmd_bind_pipeline(commands, compute, pipeline);
                device.cmd_bind_descriptor_sets(commands, compute, layout, 0, &[descriptors], &[]);
                for start in (0..total).step_by(step as usize) {
                    let mut range = [0; 8];
                    range[..4].copy_from_slice(&start.to_ne_bytes());
                    range[4..].copy_from_slice(&step.min(total - start).to_ne_bytes());
                    let stage = vk::ShaderStageFlags::COMPUTE;
                    device.cmd_push_constants(commands, layout, stage, 0, &range);
                    device.cmd_dispatch(commands, jobs.len() as u32, 1, 1);
                    device.cmd_pipeline_barrier(
                        commands,
                        vk::PipelineStageFlags::COMPUTE_SHADER,
                        vk::PipelineStageFlags::COMPUTE_SHADER,
                        vk::DependencyFlags::empty(),
                        &[barrier],
                        &[],
                        &[],
                    );
                }
            }
        })?;

        Ok((0..jobs.len())
            .map(|i| [0, 1].map(|c| self.accumulators.read((2 * i + c) * n, n)))
            .collect())
    }
}

/// A buffer in host-visible, coherent memory. Valid as long as its context.
struct Mapped {
    buffer: vk::Buffer,
    pointer: *mut u8,
    bytes: usize,
}

// SAFETY: the pointer is to memory owned by the context, which moves to the
// other thread together with this.
unsafe impl Send for Mapped {}

/// Plain integers, for which any bit pattern is valid.
trait Word: Copy {}
impl Word for u32 {}
impl Word for u64 {}

impl Mapped {
    /// Copies `values` to the buffer, starting at element `start`.
    fn write<T: Word>(&mut self, start: usize, values: &[T]) {
        assert!((start + values.len()) * size_of::<T>() <= self.bytes);
        // SAFETY: in bounds, and mapped memory is aligned to 64 bytes.
        unsafe {
            let target = self.pointer.cast::<T>().add(start);
            target.copy_from_nonoverlapping(values.as_ptr(), values.len());
        }
    }

    /// Copies `len` elements out of the buffer, starting at element `start`.
    fn read<T: Word>(&self, start: usize, len: usize) -> Vec<T> {
        assert!((start + len) * size_of::<T>() <= self.bytes);
        // SAFETY: in bounds, aligned, and initialized by an earlier write.
        unsafe { std::slice::from_raw_parts(self.pointer.cast::<T>().add(start), len) }.to_vec()
    }
}

/// A Vulkan device and everything created from it.
struct Context {
    name: String,
    limits: vk::PhysicalDeviceLimits,
    memory: vk::PhysicalDeviceMemoryProperties,
    choose_subgroup_size: bool,
    queue: vk::Queue,
    commands: vk::CommandBuffer,
    fence: vk::Fence,
    command_pool: vk::CommandPool,
    buffers: Vec<(vk::Buffer, vk::DeviceMemory)>,
    descriptor_pool: vk::DescriptorPool,
    set_layout: vk::DescriptorSetLayout,
    pipeline_layout: vk::PipelineLayout,
    shader: vk::ShaderModule,
    pipeline: vk::Pipeline,
    device: Device,
    instance: InstanceGuard,
}

/// Destroys the instance, also if creating the device fails. Keeps the
/// library loaded.
struct InstanceGuard {
    instance: Instance,
    _entry: Entry,
}

impl Drop for InstanceGuard {
    fn drop(&mut self) {
        // SAFETY: dropped after everything created from it.
        unsafe { self.instance.destroy_instance(None) };
    }
}

/// A physical device that can run the shader.
struct Candidate {
    device: vk::PhysicalDevice,
    properties: vk::PhysicalDeviceProperties,
    queue_family: u32,
    choose_subgroup_size: bool,
}

impl Context {
    /// Opens the best device with room for `shared_bytes` of workgroup memory
    /// and a buffer of `key_bytes`.
    fn new(shared_bytes: u32, key_bytes: u64) -> Result<Self> {
        // SAFETY: loading the system's Vulkan library runs its initializers,
        // which we trust like any other system library.
        let entry = unsafe { Entry::load() }.map_err(|e| GpuError::NoVulkan(e.to_string()))?;
        let application = vk::ApplicationInfo::default().api_version(vk::API_VERSION_1_3);
        let info = vk::InstanceCreateInfo::default().application_info(&application);
        // SAFETY: `info` is valid and outlives the call.
        let instance = unsafe { entry.create_instance(&info, None) }.map_err(|e| match e {
            // The loader is installed without any driver.
            vk::Result::ERROR_INCOMPATIBLE_DRIVER => GpuError::NoVulkan(e.to_string()),
            e => e.into(),
        })?;
        let instance = InstanceGuard {
            instance,
            _entry: entry,
        };
        let candidate = find_device(&instance.instance, shared_bytes, key_bytes)?;

        let priorities = [1.0];
        let queues = [vk::DeviceQueueCreateInfo::default()
            .queue_family_index(candidate.queue_family)
            .queue_priorities(&priorities)];
        let features = vk::PhysicalDeviceFeatures::default().shader_int64(true);
        let mut sizes =
            vk::PhysicalDeviceSubgroupSizeControlFeatures::default().subgroup_size_control(true);
        let mut info = vk::DeviceCreateInfo::default()
            .queue_create_infos(&queues)
            .enabled_features(&features);
        if candidate.choose_subgroup_size {
            info = info.push_next(&mut sizes);
        }
        // SAFETY: `find_device` checked that the device has these features.
        let device = unsafe {
            instance
                .instance
                .create_device(candidate.device, &info, None)
        }?;
        // From here on, dropping the context cleans up. Destroying a null
        // handle does nothing.
        // SAFETY: the device was created with one queue of this family.
        let (queue, memory) = unsafe {
            (
                device.get_device_queue(candidate.queue_family, 0),
                instance
                    .instance
                    .get_physical_device_memory_properties(candidate.device),
            )
        };
        let name = candidate.properties.device_name_as_c_str();
        let mut context = Self {
            name: name
                .unwrap_or(c"unknown GPU")
                .to_string_lossy()
                .into_owned(),
            limits: candidate.properties.limits,
            memory,
            choose_subgroup_size: candidate.choose_subgroup_size,
            queue,
            commands: vk::CommandBuffer::null(),
            fence: vk::Fence::null(),
            command_pool: vk::CommandPool::null(),
            buffers: Vec::new(),
            descriptor_pool: vk::DescriptorPool::null(),
            set_layout: vk::DescriptorSetLayout::null(),
            pipeline_layout: vk::PipelineLayout::null(),
            shader: vk::ShaderModule::null(),
            pipeline: vk::Pipeline::null(),
            device,
            instance,
        };
        let pool = vk::CommandPoolCreateInfo::default()
            .queue_family_index(candidate.queue_family)
            .flags(vk::CommandPoolCreateFlags::RESET_COMMAND_BUFFER);
        // SAFETY: plain creation calls with valid arguments.
        unsafe {
            context.command_pool = context.device.create_command_pool(&pool, None)?;
            let commands = vk::CommandBufferAllocateInfo::default()
                .command_pool(context.command_pool)
                .command_buffer_count(1);
            context.commands = context.device.allocate_command_buffers(&commands)?[0];
            context.fence = context.device.create_fence(&Default::default(), None)?;
        }
        Ok(context)
    }

    /// Creates a buffer in the first available kind of memory.
    fn buffer(
        &mut self,
        bytes: u64,
        usage: vk::BufferUsageFlags,
        kinds: &[vk::MemoryPropertyFlags],
    ) -> Result<(vk::Buffer, vk::DeviceMemory)> {
        let info = vk::BufferCreateInfo::default().size(bytes).usage(usage);
        // SAFETY: the buffer is recorded for destruction before anything can
        // fail, and bound once to memory allocated to its requirements.
        unsafe {
            let buffer = self.device.create_buffer(&info, None)?;
            self.buffers.push((buffer, vk::DeviceMemory::null()));
            let needs = self.device.get_buffer_memory_requirements(buffer);
            let types = &self.memory.memory_types[..self.memory.memory_type_count as usize];
            let mut error = GpuError::NoDevice("no usable memory type");
            for &kind in kinds {
                for (i, memory_type) in types.iter().enumerate() {
                    let allowed = needs.memory_type_bits & (1 << i) != 0;
                    if !allowed || !memory_type.property_flags.contains(kind) {
                        continue;
                    }
                    let info = vk::MemoryAllocateInfo::default()
                        .allocation_size(needs.size)
                        .memory_type_index(i as u32);
                    match self.device.allocate_memory(&info, None) {
                        Ok(memory) => {
                            if let Some(last) = self.buffers.last_mut() {
                                last.1 = memory;
                            }
                            self.device.bind_buffer_memory(buffer, memory, 0)?;
                            return Ok((buffer, memory));
                        }
                        Err(e) => error = e.into(),
                    }
                }
            }
            Err(error)
        }
    }

    /// Creates a buffer the host can write and read directly, on the device
    /// if possible.
    fn mapped_buffer(&mut self, bytes: u64) -> Result<Mapped> {
        use vk::MemoryPropertyFlags as Kind;
        let host = Kind::HOST_VISIBLE | Kind::HOST_COHERENT;
        let usage = vk::BufferUsageFlags::STORAGE_BUFFER | vk::BufferUsageFlags::TRANSFER_SRC;
        let (buffer, memory) = self.buffer(
            bytes,
            usage,
            &[host | Kind::DEVICE_LOCAL, host | Kind::HOST_CACHED, host],
        )?;
        let flags = vk::MemoryMapFlags::empty();
        // SAFETY: the memory is host-visible and not mapped yet.
        let pointer = unsafe { self.device.map_memory(memory, 0, vk::WHOLE_SIZE, flags) }?;
        Ok(Mapped {
            buffer,
            pointer: pointer.cast(),
            bytes: bytes as usize,
        })
    }

    /// Creates a device-local buffer holding all contributions.
    fn key_buffer(
        &mut self,
        key: &[BlindRotationContribution],
        bytes: u64,
        tables: &Tables,
    ) -> Result<vk::Buffer> {
        let usage = vk::BufferUsageFlags::STORAGE_BUFFER | vk::BufferUsageFlags::TRANSFER_DST;
        let (buffer, _) = self.buffer(bytes, usage, &[vk::MemoryPropertyFlags::DEVICE_LOCAL])?;
        let mut staging = self.mapped_buffer(STAGING_BYTES.min(bytes))?;
        let mut offset = 0;
        for contribution in key {
            // Both sizes are multiples of a polynomial's.
            for piece in contribution.rows().chunks(staging.bytes / size_of::<u64>()) {
                staging.write(0, &tables.convert_key(piece));
                let copy = vk::BufferCopy::default()
                    .dst_offset(offset)
                    .size(size_of_val(piece) as u64);
                offset += copy.size;
                self.submit(|device, commands| {
                    // SAFETY: both ranges are in bounds of their buffers.
                    unsafe { device.cmd_copy_buffer(commands, staging.buffer, buffer, &[copy]) };
                })?;
            }
        }
        // The staging buffer is the last one created.
        if let Some((buffer, memory)) = self.buffers.pop() {
            // SAFETY: `submit` waited for its last use, and `staging`, the
            // only pointer into it, is not used again.
            unsafe {
                self.device.destroy_buffer(buffer, None);
                self.device.free_memory(memory, None);
            }
        }
        Ok(buffer)
    }

    /// Builds the shader for the given constants and binds its buffers.
    fn pipeline(
        &mut self,
        shader: &[u8],
        constants: &[u32],
        buffers: [vk::Buffer; BUFFERS],
    ) -> Result<(vk::Pipeline, vk::PipelineLayout, vk::DescriptorSet)> {
        let stage = vk::ShaderStageFlags::COMPUTE;
        let storage = vk::DescriptorType::STORAGE_BUFFER;
        let bindings: [_; BUFFERS] = std::array::from_fn(|i| {
            vk::DescriptorSetLayoutBinding::default()
                .binding(i as u32)
                .descriptor_type(storage)
                .descriptor_count(1)
                .stage_flags(stage)
        });
        let set_layout = vk::DescriptorSetLayoutCreateInfo::default().bindings(&bindings);
        let ranges = [vk::PushConstantRange::default().stage_flags(stage).size(8)];
        let code = ash::util::read_spv(&mut std::io::Cursor::new(shader))
            .map_err(|_| GpuError::Unsupported("the shader is corrupt"))?;
        let shader = vk::ShaderModuleCreateInfo::default().code(&code);

        let entries: Vec<_> = (0..constants.len() as u32)
            .map(|i| vk::SpecializationMapEntry {
                constant_id: i,
                offset: 4 * i,
                size: 4,
            })
            .collect();
        let data: Vec<u8> = constants.iter().flat_map(|c| c.to_ne_bytes()).collect();
        let specialization = vk::SpecializationInfo::default()
            .map_entries(&entries)
            .data(&data);
        const MAIN: &CStr = c"main";
        let mut subgroup = vk::PipelineShaderStageRequiredSubgroupSizeCreateInfo::default()
            .required_subgroup_size(SUBGROUP_SIZE);

        let sizes = [vk::DescriptorPoolSize {
            ty: storage,
            descriptor_count: BUFFERS as u32,
        }];
        let pool = vk::DescriptorPoolCreateInfo::default()
            .max_sets(1)
            .pool_sizes(&sizes);

        // SAFETY: arguments are valid and match the shader's interface. Every
        // handle is stored in the context as soon as it exists.
        unsafe {
            self.set_layout = self
                .device
                .create_descriptor_set_layout(&set_layout, None)?;
            let set_layouts = [self.set_layout];
            let layout = vk::PipelineLayoutCreateInfo::default()
                .set_layouts(&set_layouts)
                .push_constant_ranges(&ranges);
            self.pipeline_layout = self.device.create_pipeline_layout(&layout, None)?;
            self.shader = self.device.create_shader_module(&shader, None)?;
            let mut shader_stage = vk::PipelineShaderStageCreateInfo::default()
                .stage(stage)
                .module(self.shader)
                .name(MAIN)
                .specialization_info(&specialization);
            if self.choose_subgroup_size {
                shader_stage = shader_stage.push_next(&mut subgroup);
            }
            let info = vk::ComputePipelineCreateInfo::default()
                .stage(shader_stage)
                .layout(self.pipeline_layout);
            self.pipeline = self
                .device
                .create_compute_pipelines(vk::PipelineCache::null(), &[info], None)
                .map_err(|(_, error)| error)?[0];

            self.descriptor_pool = self.device.create_descriptor_pool(&pool, None)?;
            let sets = vk::DescriptorSetAllocateInfo::default()
                .descriptor_pool(self.descriptor_pool)
                .set_layouts(&set_layouts);
            let set = self.device.allocate_descriptor_sets(&sets)?[0];
            for (i, &buffer) in buffers.iter().enumerate() {
                let range = [vk::DescriptorBufferInfo {
                    buffer,
                    offset: 0,
                    range: vk::WHOLE_SIZE,
                }];
                let write = vk::WriteDescriptorSet::default()
                    .dst_set(set)
                    .dst_binding(i as u32)
                    .descriptor_type(storage)
                    .buffer_info(&range);
                self.device.update_descriptor_sets(&[write], &[]);
            }
            Ok((self.pipeline, self.pipeline_layout, set))
        }
    }

    /// Records commands, runs them and waits until they are done.
    fn submit(&mut self, record: impl FnOnce(&Device, vk::CommandBuffer)) -> Result<()> {
        let begin = vk::CommandBufferBeginInfo::default()
            .flags(vk::CommandBufferUsageFlags::ONE_TIME_SUBMIT);
        let to_host = vk::MemoryBarrier::default()
            .src_access_mask(vk::AccessFlags::SHADER_WRITE | vk::AccessFlags::TRANSFER_WRITE)
            .dst_access_mask(vk::AccessFlags::HOST_READ | vk::AccessFlags::SHADER_READ);
        let commands = [self.commands];
        // SAFETY: the previous submission has finished, or returned an error
        // after which the caller gives up on this context.
        unsafe {
            self.device.begin_command_buffer(self.commands, &begin)?;
            record(&self.device, self.commands);
            self.device.cmd_pipeline_barrier(
                self.commands,
                vk::PipelineStageFlags::COMPUTE_SHADER | vk::PipelineStageFlags::TRANSFER,
                vk::PipelineStageFlags::HOST | vk::PipelineStageFlags::COMPUTE_SHADER,
                vk::DependencyFlags::empty(),
                &[to_host],
                &[],
                &[],
            );
            self.device.end_command_buffer(self.commands)?;
            let submit = vk::SubmitInfo::default().command_buffers(&commands);
            self.device
                .queue_submit(self.queue, &[submit], self.fence)?;
            self.device.wait_for_fences(&[self.fence], true, TIMEOUT)?;
            self.device.reset_fences(&[self.fence])?;
        }
        Ok(())
    }
}

impl Drop for Context {
    fn drop(&mut self) {
        // SAFETY: nothing is running after the wait, or the device is lost.
        // Handles are destroyed once, users before what they use.
        unsafe {
            let _ = self.device.device_wait_idle();
            self.device.destroy_pipeline(self.pipeline, None);
            self.device.destroy_shader_module(self.shader, None);
            self.device
                .destroy_pipeline_layout(self.pipeline_layout, None);
            self.device
                .destroy_descriptor_pool(self.descriptor_pool, None);
            self.device
                .destroy_descriptor_set_layout(self.set_layout, None);
            for &(buffer, memory) in &self.buffers {
                self.device.destroy_buffer(buffer, None);
                self.device.free_memory(memory, None);
            }
            self.device.destroy_fence(self.fence, None);
            self.device.destroy_command_pool(self.command_pool, None);
            self.device.destroy_device(None);
        }
        // `instance` is dropped after this.
        let _ = &self.instance;
    }
}

/// Returns the best suitable device, discrete GPUs first.
fn find_device(instance: &Instance, shared_bytes: u32, key_bytes: u64) -> Result<Candidate> {
    let mut reason = "none found";
    let mut best: Option<(u8, Candidate)> = None;
    // SAFETY: queries on physical devices of this instance.
    for device in unsafe { instance.enumerate_physical_devices() }? {
        // SAFETY: as above.
        let (properties, features, families) = unsafe {
            (
                instance.get_physical_device_properties(device),
                instance.get_physical_device_features(device),
                instance.get_physical_device_queue_family_properties(device),
            )
        };
        let rank = match properties.device_type {
            vk::PhysicalDeviceType::DISCRETE_GPU => 2,
            vk::PhysicalDeviceType::INTEGRATED_GPU => 1,
            vk::PhysicalDeviceType::VIRTUAL_GPU => 0,
            // Our own CPU code is faster than a software Vulkan device.
            _ => continue,
        };
        let limits = &properties.limits;
        let compute = families
            .iter()
            .position(|family| family.queue_flags.contains(vk::QueueFlags::COMPUTE));
        let problem = if properties.api_version < vk::API_VERSION_1_1 {
            Some("Vulkan 1.1 is required")
        } else if features.shader_int64 == vk::FALSE {
            Some("no 64-bit integers in shaders")
        } else if limits.max_compute_shared_memory_size < shared_bytes
            || limits.max_compute_work_group_invocations < WORKGROUP_SIZE
            || limits.max_compute_work_group_size[0] < WORKGROUP_SIZE
        {
            Some("workgroups are too small")
        } else if u64::from(limits.max_storage_buffer_range) < key_bytes {
            Some("the key is larger than a buffer may be")
        } else {
            None
        };
        let (None, Some(queue_family)) = (problem, compute) else {
            reason = problem.unwrap_or("no compute queue");
            continue;
        };
        if best.as_ref().is_none_or(|&(other, _)| rank > other) {
            let candidate = Candidate {
                device,
                properties,
                queue_family: queue_family as u32,
                choose_subgroup_size: can_choose_subgroup_size(instance, device, &properties),
            };
            best = Some((rank, candidate));
        }
    }
    best.map(|(_, candidate)| candidate)
        .ok_or(GpuError::NoDevice(reason))
}

/// Returns whether the shader may ask for [`SUBGROUP_SIZE`].
fn can_choose_subgroup_size(
    instance: &Instance,
    device: vk::PhysicalDevice,
    properties: &vk::PhysicalDeviceProperties,
) -> bool {
    if properties.api_version < vk::API_VERSION_1_3 {
        return false;
    }
    let mut sizes = vk::PhysicalDeviceSubgroupSizeControlProperties::default();
    let mut all = vk::PhysicalDeviceProperties2::default().push_next(&mut sizes);
    // SAFETY: Vulkan 1.3 devices know this structure, and always have the
    // feature it belongs to.
    unsafe { instance.get_physical_device_properties2(device, &mut all) };
    let range = sizes.min_subgroup_size..=sizes.max_subgroup_size;
    range.contains(&SUBGROUP_SIZE)
        && sizes
            .required_subgroup_size_stages
            .contains(vk::ShaderStageFlags::COMPUTE)
        && WORKGROUP_SIZE <= SUBGROUP_SIZE * sizes.max_compute_workgroup_subgroups
}
