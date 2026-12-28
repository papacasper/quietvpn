//! The program's own icons, drawn in code: straight RGBA, 8 bits a channel.
//!
//! Also included by `build.rs` for the icon of the executable, so this file
//! uses nothing but `std`.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// The program itself: a filled disc with a crescent cut.
    App,
    /// Hollow ring.
    Disconnected,
    /// Ring open at the top with three dots.
    Connecting,
    /// Filled disc with a tick.
    Connected,
    /// Triangle with an exclamation mark.
    Error,
}

fn distance_to_segment(p: (f32, f32), a: (f32, f32), b: (f32, f32)) -> f32 {
    let (dx, dy) = (b.0 - a.0, b.1 - a.1);
    let t = (((p.0 - a.0) * dx + (p.1 - a.1) * dy) / (dx * dx + dy * dy)).clamp(0.0, 1.0);
    ((p.0 - a.0 - t * dx).powi(2) + (p.1 - a.1 - t * dy).powi(2)).sqrt()
}

/// Colour at a point of the unit square, or `None` where transparent.
fn sample(kind: Kind, x: f32, y: f32) -> Option<[u8; 3]> {
    const WHITE: [u8; 3] = [255, 255, 255];
    let p = (x, y);
    let r = ((x - 0.5).powi(2) + (y - 0.5).powi(2)).sqrt();
    match kind {
        Kind::App => {
            let bite = ((x - 0.66).powi(2) + (y - 0.36).powi(2)).sqrt();
            (r <= 0.48).then_some(if bite < 0.24 { WHITE } else { [20, 140, 132] })
        }
        Kind::Disconnected => (0.29..=0.45).contains(&r).then_some([140, 146, 156]),
        Kind::Connecting => {
            let amber = [232, 160, 24];
            let dot = [0.3, 0.5, 0.7]
                .iter()
                .any(|cx| ((x - cx).powi(2) + (y - 0.5).powi(2)).sqrt() < 0.075);
            let gap = y < 0.5 && (x - 0.5).abs() < (0.5 - y) * 0.7;
            (dot || ((0.34..=0.47).contains(&r) && !gap)).then_some(amber)
        }
        Kind::Connected => {
            (r <= 0.48).then(|| {
                let tick = distance_to_segment(p, (0.27, 0.52), (0.43, 0.68))
                    .min(distance_to_segment(p, (0.43, 0.68), (0.74, 0.35)));
                if tick < 0.07 { WHITE } else { [30, 158, 84] }
            })
        }
        Kind::Error => {
            let inside = (0.05..=0.93).contains(&y) && (x - 0.5).abs() <= (y - 0.05) * 0.56;
            inside.then(|| {
                let bar = distance_to_segment(p, (0.5, 0.36), (0.5, 0.63)) < 0.065;
                let dot = ((x - 0.5).powi(2) + (y - 0.79).powi(2)).sqrt() < 0.075;
                if bar || dot { WHITE } else { [208, 52, 56] }
            })
        }
    }
}

pub fn rgba(kind: Kind, size: u32) -> Vec<u8> {
    const N: u32 = 4;
    let mut out = Vec::with_capacity((size * size * 4) as usize);
    for y in 0..size {
        for x in 0..size {
            let (mut sum, mut hits) = ([0u32; 3], 0u32);
            for sy in 0..N {
                for sx in 0..N {
                    let at =
                        |p: u32, s: u32| (p as f32 + (s as f32 + 0.5) / N as f32) / size as f32;
                    if let Some(c) = sample(kind, at(x, sx), at(y, sy)) {
                        (0..3).for_each(|i| sum[i] += u32::from(c[i]));
                        hits += 1;
                    }
                }
            }
            let colour = sum.map(|c| c.checked_div(hits).unwrap_or(0) as u8);
            out.extend(colour);
            out.push((hits * 255 / (N * N)) as u8);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tray_shapes_differ_without_colour() {
        let kinds = [
            Kind::Disconnected,
            Kind::Connecting,
            Kind::Connected,
            Kind::Error,
        ];
        let masks: Vec<Vec<bool>> = kinds
            .iter()
            .map(|k| rgba(*k, 16).chunks(4).map(|p| p[3] > 127).collect())
            .collect();
        for (i, a) in masks.iter().enumerate() {
            for b in &masks[i + 1..] {
                let differing = a.iter().zip(b).filter(|(x, y)| x != y).count();
                assert!(differing > 20, "{differing}");
            }
        }
    }
}
