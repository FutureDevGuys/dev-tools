use std::{env, fs, path::PathBuf};

const ENGLISH_US: u16 = 0x0409;
const UNICODE: u16 = 1200;

pub(crate) fn embed() {
    println!("cargo:rerun-if-changed=../windows_resources.rs");
    if env::var("TARGET").as_deref() != Ok("x86_64-pc-windows-msvc") {
        return;
    }
    let name = env::var("CARGO_PKG_NAME").expect("Cargo supplies the package name");
    let version = env::var("CARGO_PKG_VERSION").expect("Cargo supplies the package version");
    let version_number = [
        env::var("CARGO_PKG_VERSION_MAJOR"),
        env::var("CARGO_PKG_VERSION_MINOR"),
        env::var("CARGO_PKG_VERSION_PATCH"),
    ]
    .map(|part| {
        part.expect("Cargo supplies the version component")
            .parse::<u16>()
            .expect("Windows version components must fit in 16 bits")
    });
    let path =
        PathBuf::from(env::var_os("OUT_DIR").expect("Cargo supplies OUT_DIR")).join("windows.res");
    fs::write(&path, resources(&name, &version, version_number))
        .expect("write Windows resources in OUT_DIR");
    println!("cargo:rustc-link-arg-bins=/MANIFEST:NO");
    println!("cargo:rustc-link-arg-bins={}", path.display());
}

pub(crate) fn resources(name: &str, version: &str, [major, minor, patch]: [u16; 3]) -> Vec<u8> {
    let manifest = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity type="win32" name="{name}" version="{major}.{minor}.{patch}.0" processorArchitecture="amd64"/>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security><requestedPrivileges>
      <requestedExecutionLevel level="asInvoker" uiAccess="false"/>
    </requestedPrivileges></security>
  </trustInfo>
</assembly>
"#
    );
    let version_ms = (u32::from(major) << 16) | u32::from(minor);
    let version_ls = u32::from(patch) << 16;
    let fixed = [
        0xfeef04bd, 0x00010000, version_ms, version_ls, version_ms, version_ls, 0x3f, 0,
        0x00040004, 1, 0, 0, 0,
    ];
    let mut version_info = Vec::new();
    version_block(&mut version_info, "VS_VERSION_INFO", 52, 0, |data| {
        for word in fixed {
            data.extend(word.to_le_bytes());
        }
        version_block(data, "StringFileInfo", 0, 1, |data| {
            version_block(data, "040904B0", 0, 1, |data| {
                for (key, value) in [
                    ("FileDescription", name),
                    ("FileVersion", version),
                    ("InternalName", name),
                    ("OriginalFilename", &format!("{name}.exe")),
                    ("ProductName", name),
                    ("ProductVersion", version),
                ] {
                    let length = u16::try_from(value.encode_utf16().count() + 1)
                        .expect("version string length must fit in 16 bits");
                    version_block(data, key, length, 1, |data| utf16z(data, value));
                }
            });
        });
        version_block(data, "VarFileInfo", 0, 1, |data| {
            version_block(data, "Translation", 4, 0, |data| {
                data.extend(ENGLISH_US.to_le_bytes());
                data.extend(UNICODE.to_le_bytes());
            });
        });
    });

    let mut result = Vec::new();
    resource(&mut result, 0, 0, 0, 0, &[]);
    resource(&mut result, 16, 1, 0x30, ENGLISH_US, &version_info);
    resource(&mut result, 24, 1, 0x30, ENGLISH_US, manifest.as_bytes());
    result
}

fn version_block(
    data: &mut Vec<u8>,
    key: &str,
    value_length: u16,
    kind: u16,
    body: impl FnOnce(&mut Vec<u8>),
) {
    align(data);
    let start = data.len();
    data.extend([0, 0]);
    data.extend(value_length.to_le_bytes());
    data.extend(kind.to_le_bytes());
    utf16z(data, key);
    align(data);
    body(data);
    let length =
        u16::try_from(data.len() - start).expect("version block length must fit in 16 bits");
    data[start..start + 2].copy_from_slice(&length.to_le_bytes());
}

fn resource(data: &mut Vec<u8>, kind: u16, id: u16, flags: u16, language: u16, body: &[u8]) {
    let length = u32::try_from(body.len()).expect("resource length must fit in 32 bits");
    data.extend(length.to_le_bytes());
    data.extend(32_u32.to_le_bytes());
    for word in [0xffff, kind, 0xffff, id, 0, 0, flags, language] {
        data.extend(word.to_le_bytes());
    }
    data.extend([0; 8]);
    data.extend(body);
    align(data);
}

fn utf16z(data: &mut Vec<u8>, value: &str) {
    for word in value.encode_utf16().chain(std::iter::once(0)) {
        data.extend(word.to_le_bytes());
    }
}

fn align(data: &mut Vec<u8>) {
    data.resize(data.len().next_multiple_of(4), 0);
}
