#[tokio::main]
async fn main() {
    let _ = tokio::spawn(async {}).await;
    println!("{}", m0a_baseline::touch());
}
