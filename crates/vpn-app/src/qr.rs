//! QR codes for share links, rendered as SVG for the web view.

use qrcode::render::svg;
use qrcode::QrCode;

/// Black-on-white QR code of `data` (with the quiet zone scanners need), or `None` if it is
/// too long to encode.
pub fn svg(data: &str) -> Option<String> {
    let code = QrCode::new(data.as_bytes()).ok()?;
    Some(
        code.render::<svg::Color<'_>>()
            .min_dimensions(256, 256)
            .dark_color(svg::Color("#000000"))
            .light_color(svg::Color("#ffffff"))
            .build(),
    )
}

#[cfg(test)]
mod tests {
    #[test]
    fn renders_svg() {
        let svg = super::svg("vless://id@203.0.113.10:443").unwrap();
        assert!(svg.starts_with("<?xml") && svg.contains("<svg"));
        assert!(super::svg(&"x".repeat(8000)).is_none());
    }
}
