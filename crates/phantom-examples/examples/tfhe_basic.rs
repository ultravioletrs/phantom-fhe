fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("{}", phantom_examples::tfhe_basic()?);
    Ok(())
}
