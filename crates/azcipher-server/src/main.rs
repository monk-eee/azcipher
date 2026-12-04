rallocator::rallocator!(backend = dynamic, default = system);

fn main() -> std::process::ExitCode {
    azcipher_server::cli::main()
}
