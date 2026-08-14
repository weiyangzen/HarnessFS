fn main() {
    if let Err(error) =
        harnessfs_watermark_repair_reserve_evidence::main_entry(std::env::args())
    {
        eprintln!("{error}");
        std::process::exit(1);
    }
}
