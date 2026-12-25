fn main() {
    // Манифест requireAdministrator встраивается через mt.exe, которого нет в
    // минимальном MSVC-тулчейне; повышение прав обеспечивается вызовом
    // `Start-Process -Verb RunAs` из Tauri-бэкенда. Здесь только пересборка
    // при смене исходников.
    println!("cargo:rerun-if-changed=src/main.rs");
}
