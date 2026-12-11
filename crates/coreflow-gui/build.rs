fn main() {
    println!("cargo:rerun-if-changed=../../platforms/windows/AppIcon.ico");

    #[cfg(windows)]
    {
        let mut res = winresource::WindowsResource::new();
        res.set_icon("../../platforms/windows/AppIcon.ico")
            .set("ProductName", "CoreFlow")
            .set("FileDescription", "CoreFlow Native Proxy Client")
            .set("CompanyName", "CoreFlow");
        if let Err(err) = res.compile() {
            panic!("failed to compile Windows icon/version resource: {err}");
        }
    }
}
