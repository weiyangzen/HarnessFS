fn main() {
    match harnessfs_one_node_raid5_service_ha::run_release_matrix() {
        Ok(summary) => println!("{summary}"),
        Err(error) => {
            eprintln!("one-node RAID5 service-HA release matrix failed: {error}");
            std::process::exit(1);
        }
    }
}
