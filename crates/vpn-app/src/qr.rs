//! QR codes for share links, rendered into a Slint image.

use qrcode::{Color, QrCode};
use slint::{Image, Rgba8Pixel, SharedPixelBuffer};

/// Pixels per QR module; the UI scales the image down with pixelated filtering.
const SCALE: usize = 8;
/// Light border, in modules, that scanners need around the code.
const QUIET_ZONE: usize = 4;

/// Black-on-white QR code of `data`, or `None` if it is too long to encode.
pub fn image(data: &str) -> Option<Image> {
    let code = QrCode::new(data.as_bytes()).ok()?;
    let modules = code.width();
    let colors = code.to_colors();
    let side = (modules + 2 * QUIET_ZONE) * SCALE;
    let mut buffer = SharedPixelBuffer::<Rgba8Pixel>::new(side as u32, side as u32);
    let pixels = buffer.make_mut_slice();
    for (y, row) in pixels.chunks_mut(side).enumerate() {
        for (x, px) in row.iter_mut().enumerate() {
            let (mx, my) = (x / SCALE, y / SCALE);
            let dark = (QUIET_ZONE..QUIET_ZONE + modules).contains(&mx)
                && (QUIET_ZONE..QUIET_ZONE + modules).contains(&my)
                && colors[(my - QUIET_ZONE) * modules + (mx - QUIET_ZONE)] == Color::Dark;
            let v = if dark { 0 } else { 255 };
            *px = Rgba8Pixel {
                r: v,
                g: v,
                b: v,
                a: 255,
            };
        }
    }
    Some(Image::from_rgba8(buffer))
}
