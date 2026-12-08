// Windows: embed the app icon and version info into swingpro.exe
// (Explorer, shortcuts, taskbar, installer list).
fn main() {
    println!("cargo:rerun-if-changed=assets/swingpro.ico");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let mut res = winresource::WindowsResource::new();
    res.set_icon("assets/swingpro.ico")
        .set("ProductName", "SwingPRO")
        .set("FileDescription", "SwingPRO")
        .set("CompanyName", "SwingPRO")
        .set("OriginalFilename", "swingpro.exe");
    if let Err(e) = res.compile() {
        // Missing Windows SDK (rc.exe) should not block a build: the exe just has no icon.
        println!("cargo:warning=no icon embedded: {e}");
    }
}
