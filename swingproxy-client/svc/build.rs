// Windows: version info for swingpro-svc.exe (Services list, Task Manager).
fn main() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let mut res = winresource::WindowsResource::new();
    res.set_icon("../app/assets/swingpro.ico")
        .set("ProductName", "SwingPRO")
        .set("FileDescription", "SwingPRO VPN Service")
        .set("CompanyName", "SwingPRO")
        .set("OriginalFilename", "swingpro-svc.exe");
    if let Err(e) = res.compile() {
        println!("cargo:warning=no version info embedded: {e}");
    }
}
