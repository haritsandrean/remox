fn main() {
    slint_build::compile("ui/app.slint").expect("gagal mengompilasi ui/app.slint");
    embed_windows_resources();
}

fn embed_windows_resources() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let manifest_dir = std::path::PathBuf::from(
        std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR tidak tersedia"),
    );
    let ico_path = manifest_dir.join("../../assets/remox.ico");
    assert!(
        ico_path.exists(),
        "berkas ikon tidak ditemukan: {}",
        ico_path.display()
    );
    println!("cargo:rerun-if-changed={}", ico_path.display());

    #[cfg(target_os = "windows")]
    {
        let mut res = winresource::WindowsResource::new();
        res.set_icon(
            ico_path
                .to_str()
                .expect("path remox.ico harus valid UTF-8"),
        );
        res.set("ProductName", "Remox");
        res.set("FileDescription", "Remox Desktop Connection Manager");
        res.set("OriginalFilename", "Remox.exe");
        res.set("InternalName", "remox");
        res.set("LegalCopyright", "GPL-3.0-only");
        res.set("FileVersion", "0.1.0.0");
        res.set("ProductVersion", "0.1.0.0");
        res.compile()
            .expect("gagal menyematkan resource Windows (ikon dan metadata)");
    }
}
