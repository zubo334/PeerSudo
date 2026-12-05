//! The approver's icon, drawn at any size: a white check on a blue rounded square,
//! with an orange dot while requests wait. Drawn in code, so there is no image file to ship.

const BLUE: [f32; 3] = [37.0, 99.0, 235.0];
const WHITE: [f32; 3] = [255.0, 255.0, 255.0];
const ORANGE: [f32; 3] = [249.0, 115.0, 22.0];

/// Straight (not premultiplied) RGBA, rows top to bottom.
pub fn rgba(size: u32, waiting: bool) -> Vec<u8> {
    let s = size as f32;
    let check = [(0.27, 0.53), (0.44, 0.70), (0.75, 0.33)].map(|(x, y)| (x * s, y * s));
    let (radius, half, stroke) = (0.22 * s, s / 2.0 - 0.5, 0.11 * s);
    let (dot, dot_radius, ring) = ((0.78 * s, 0.22 * s), 0.2 * s, (0.06 * s).max(1.0));
    let mut out = Vec::with_capacity((size * size * 4) as usize);
    for y in 0..size {
        for x in 0..size {
            let (px, py) = (x as f32 + 0.5, y as f32 + 0.5);
            // Signed distances: the rounded square, the check's two strokes, the dot.
            let (qx, qy) = ((px - s / 2.0).abs() - (half - radius), (py - s / 2.0).abs() - (half - radius));
            let square = qx.max(0.0).hypot(qy.max(0.0)) + qx.max(qy).min(0.0) - radius;
            let mark = segment(px, py, check[0], check[1]).min(segment(px, py, check[1], check[2])) - stroke / 2.0;
            let mut pixel = over([0.0; 4], BLUE, coverage(square));
            pixel = over(pixel, WHITE, coverage(square).min(coverage(mark)));
            if waiting {
                let from_dot = (px - dot.0).hypot(py - dot.1);
                pixel = over(pixel, WHITE, coverage(from_dot - dot_radius - ring));
                pixel = over(pixel, ORANGE, coverage(from_dot - dot_radius));
            }
            out.extend(pixel.map(|c| c.round() as u8));
        }
    }
    out
}

/// How much of a pixel lies inside a shape, from its signed distance (one pixel of antialiasing).
fn coverage(distance: f32) -> f32 {
    (0.5 - distance).clamp(0.0, 1.0)
}

/// Paints `color` with opacity `alpha` over a straight-alpha pixel.
fn over(below: [f32; 4], color: [f32; 3], alpha: f32) -> [f32; 4] {
    let below_alpha = below[3] / 255.0;
    let out_alpha = alpha + below_alpha * (1.0 - alpha);
    if out_alpha == 0.0 {
        return [0.0; 4];
    }
    let mix = |i: usize| (color[i] * alpha + below[i] * below_alpha * (1.0 - alpha)) / out_alpha;
    [mix(0), mix(1), mix(2), out_alpha * 255.0]
}

fn segment(px: f32, py: f32, (ax, ay): (f32, f32), (bx, by): (f32, f32)) -> f32 {
    let (dx, dy) = (bx - ax, by - ay);
    let t = (((px - ax) * dx + (py - ay) * dy) / (dx * dx + dy * dy)).clamp(0.0, 1.0);
    (px - ax - t * dx).hypot(py - ay - t * dy)
}

#[cfg(test)]
mod tests {
    #[test]
    fn corners_are_clear_the_check_is_white_and_the_dot_shows_when_waiting() {
        let size = 32;
        let px = |waiting, x: u32, y: u32| super::rgba(size, waiting)[((y * size + x) * 4) as usize..][..4].to_vec();
        assert_eq!(px(false, 0, 0)[3], 0, "outside the rounded corner");
        assert_eq!(px(false, 2, 16), vec![0x25, 0x63, 0xEB, 255], "blue background");
        let joint = px(false, (0.44 * 32.0) as u32, (0.70 * 32.0) as u32 - 1);
        assert!(joint[..3].iter().all(|&c| c > 200), "white check at its joint: {joint:?}");
        let (dot_x, dot_y) = ((0.78 * 32.0) as u32, (0.22 * 32.0) as u32);
        assert_eq!(px(true, dot_x, dot_y), vec![249, 115, 22, 255], "orange dot while waiting");
        assert_eq!(px(false, dot_x, dot_y), vec![0x25, 0x63, 0xEB, 255], "no dot otherwise");
    }
}
