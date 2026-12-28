//! Web Mercator map: projection, camera, land tiles and pins.
//!
//! World coordinates are logical pixels at the starting zoom: the whole world
//! is `WORLD` wide and tall. Screen = (world - camera) * zoom + window middle.

use crate::api::ListedServer;

pub const WORLD: f32 = 2000.0;
pub const MIN_ZOOM: f32 = 1.0;
pub const MAX_ZOOM: f32 = 4.0;
/// Zoom used when a connection is being shown.
pub const ACTIVE_ZOOM: f32 = 1.1;
pub const GLIDE_SECS: f32 = 0.8;
const WHEEL_STEP: f32 = 1.15;

/// Latitude and longitude to world coordinates.
pub fn project(latitude: f64, longitude: f64) -> (f32, f32) {
    let lat = latitude.clamp(-85.051_128, 85.051_128).to_radians();
    let x = (longitude + 180.0) / 360.0;
    let y = (1.0 - (lat.tan() + 1.0 / lat.cos()).ln() / std::f64::consts::PI) / 2.0;
    (x as f32 * WORLD, y as f32 * WORLD)
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct View {
    /// World point at the middle of the window.
    pub x: f32,
    pub y: f32,
    pub zoom: f32,
}

#[derive(Debug, Clone, Copy)]
struct Glide {
    from: View,
    to: View,
    elapsed: f32,
}

#[derive(Debug, Clone, Copy)]
pub struct Camera {
    pub view: View,
    width: f32,
    height: f32,
    /// Width at the left hidden under the card.
    covered: f32,
    glide: Option<Glide>,
}

impl Camera {
    pub fn new(width: f32, height: f32, covered: f32) -> Self {
        let view = View {
            x: WORLD / 2.0,
            y: WORLD / 2.0,
            zoom: MIN_ZOOM,
        };
        Camera {
            view,
            width,
            height,
            covered,
            glide: None,
        }
    }

    pub fn gliding(&self) -> bool {
        self.glide.is_some()
    }

    pub fn resize(&mut self, width: f32, height: f32, covered: f32) {
        (self.width, self.height, self.covered) = (width, height, covered);
        self.view = self.clamp(self.view);
    }

    /// Screen position of the world's top left corner.
    pub fn origin(&self) -> (f32, f32) {
        let v = self.view;
        (
            self.width / 2.0 - v.x * v.zoom,
            self.height / 2.0 - v.y * v.zoom,
        )
    }

    /// Keep the window inside the map; centre the map if it is smaller.
    fn clamp(&self, mut v: View) -> View {
        v.zoom = v.zoom.clamp(MIN_ZOOM, MAX_ZOOM);
        let axis = |centre: f32, size: f32| {
            let half = size / 2.0 / v.zoom;
            if half * 2.0 >= WORLD {
                WORLD / 2.0
            } else {
                centre.clamp(half, WORLD - half)
            }
        };
        v.x = axis(v.x, self.width);
        v.y = axis(v.y, self.height);
        v
    }

    /// The view that puts `point` in the middle of the uncovered area.
    pub fn view_of(&self, point: (f32, f32), zoom: f32) -> View {
        self.clamp(View {
            x: point.0 - self.covered / 2.0 / zoom,
            y: point.1,
            zoom,
        })
    }

    pub fn jump(&mut self, to: View) {
        self.glide = None;
        self.view = self.clamp(to);
    }

    pub fn glide_to(&mut self, to: View) {
        let to = self.clamp(to);
        self.glide = (to != self.view).then_some(Glide {
            from: self.view,
            to,
            elapsed: 0.0,
        });
    }

    /// Advance a glide by `seconds`. Returns whether it is still moving.
    pub fn advance(&mut self, seconds: f32) -> bool {
        let Some(mut glide) = self.glide else {
            return false;
        };
        glide.elapsed += seconds;
        let t = (glide.elapsed / GLIDE_SECS).min(1.0);
        if t >= 1.0 {
            self.view = glide.to;
            self.glide = None;
            return false;
        }
        let eased = 1.0 - (1.0 - t).powi(3);
        let mix = |a: f32, b: f32| a + (b - a) * eased;
        self.view = self.clamp(View {
            x: mix(glide.from.x, glide.to.x),
            y: mix(glide.from.y, glide.to.y),
            zoom: mix(glide.from.zoom, glide.to.zoom),
        });
        self.glide = Some(glide);
        true
    }

    /// Follow the pointer by a screen offset.
    pub fn drag(&mut self, dx: f32, dy: f32) {
        let v = self.view;
        self.jump(View {
            x: v.x - dx / v.zoom,
            y: v.y - dy / v.zoom,
            zoom: v.zoom,
        });
    }

    /// The view at `zoom` that keeps the world point under `(sx, sy)` in place.
    fn zoomed_about(&self, sx: f32, sy: f32, zoom: f32) -> View {
        let v = self.view;
        let zoom = zoom.clamp(MIN_ZOOM, MAX_ZOOM);
        let (dx, dy) = (sx - self.width / 2.0, sy - self.height / 2.0);
        self.clamp(View {
            x: v.x + dx / v.zoom - dx / zoom,
            y: v.y + dy / v.zoom - dy / zoom,
            zoom,
        })
    }

    /// `notches` is positive to zoom in; fractions come from touch pads.
    pub fn wheel(&mut self, sx: f32, sy: f32, notches: f32) {
        let zoom = self.view.zoom * WHEEL_STEP.powf(notches);
        let to = self.zoomed_about(sx, sy, zoom);
        self.jump(to);
    }

    /// Glide to the next whole zoom level in (`direction` > 0) or out.
    pub fn step(&mut self, direction: i32, about: Option<(f32, f32)>) {
        let zoom = self.glide.map_or(self.view.zoom, |g| g.to.zoom);
        let next = if direction > 0 {
            (zoom + 0.01).floor() + 1.0
        } else {
            (zoom - 0.01).ceil() - 1.0
        };
        let (sx, sy) = about.unwrap_or(((self.covered + self.width) / 2.0, self.height / 2.0));
        let to = self.zoomed_about(sx, sy, next);
        self.glide_to(to);
    }
}

// ---- land -------------------------------------------------------------------

/// Side of a tile in pixels at its own level.
pub const TILE: f32 = 512.0;
/// Zoom factors tiles are drawn at.
const LEVELS: [f32; 5] = [1.0, 1.5, 2.0, 3.0, 4.0];

struct Ring {
    points: Vec<(f32, f32)>,
    min: (f32, f32),
    max: (f32, f32),
}

/// Projected land outlines; lakes are inner rings, filled by the even-odd rule.
pub struct Land(Vec<Ring>);

impl Land {
    /// Reads the format written by `scripts/pack-land.py`.
    pub fn parse(data: &[u8]) -> Option<Land> {
        fn take<const N: usize>(data: &mut &[u8]) -> Option<[u8; N]> {
            let (head, rest) = data.split_first_chunk::<N>()?;
            *data = rest;
            Some(*head)
        }
        let mut data = data;
        let count = u32::from_le_bytes(take(&mut data)?);
        let mut rings = Vec::new();
        for _ in 0..count {
            let len = u32::from_le_bytes(take(&mut data)?);
            let mut ring = Ring {
                points: Vec::new(),
                min: (f32::MAX, f32::MAX),
                max: (f32::MIN, f32::MIN),
            };
            for _ in 0..len {
                let lon = f64::from(i16::from_le_bytes(take(&mut data)?)) / 100.0;
                let lat = f64::from(i16::from_le_bytes(take(&mut data)?)) / 100.0;
                let p = project(lat, lon);
                ring.min = (ring.min.0.min(p.0), ring.min.1.min(p.1));
                ring.max = (ring.max.0.max(p.0), ring.max.1.max(p.1));
                ring.points.push(p);
            }
            rings.push(ring);
        }
        Some(Land(rings))
    }

    /// Anti-aliased coverage (0..=255) of a `size` by `size` pixel image whose
    /// top left is world point `(left, top)`, with `scale` pixels per world unit.
    pub fn rasterize(&self, left: f32, top: f32, scale: f32, size: usize) -> Vec<u8> {
        const SUB: usize = 4;
        let extent = size as f32 / scale;
        let mut crossings: Vec<Vec<f32>> = vec![Vec::new(); size * SUB];
        for ring in &self.0 {
            // A closed ring wholly to one side adds nothing inside the image.
            if ring.max.0 < left
                || ring.min.0 > left + extent
                || ring.max.1 < top
                || ring.min.1 > top + extent
            {
                continue;
            }
            let to_px = |p: &(f32, f32)| ((p.0 - left) * scale, (p.1 - top) * scale * SUB as f32);
            let mut previous = ring.points.last().map(to_px);
            for point in &ring.points {
                let b = to_px(point);
                if let Some(a) = previous.replace(b) {
                    let (upper, lower) = if a.1 < b.1 { (a, b) } else { (b, a) };
                    // Sample rows are at half-integers.
                    let first = (upper.1 - 0.5).ceil().max(0.0) as usize;
                    let last = (lower.1 - 0.5).ceil().max(0.0) as usize;
                    for (row, list) in crossings.iter_mut().enumerate().take(last).skip(first) {
                        let t = (row as f32 + 0.5 - upper.1) / (lower.1 - upper.1);
                        list.push(upper.0 + t * (lower.0 - upper.0));
                    }
                }
            }
        }
        let mut out = vec![0u8; size * size];
        let mut line = vec![0f32; size];
        for (y, pixels) in out.chunks_exact_mut(size).enumerate() {
            line.fill(0.0);
            for list in &mut crossings[y * SUB..(y + 1) * SUB] {
                list.sort_unstable_by(f32::total_cmp);
                for span in list.as_chunks::<2>().0 {
                    let from = span[0].clamp(0.0, size as f32);
                    let to = span[1].clamp(0.0, size as f32);
                    if to <= from {
                        continue;
                    }
                    let (a, b) = (from as usize, (to as usize).min(size - 1));
                    if a == b {
                        line[a] += to - from;
                    } else {
                        line[a] += (a + 1) as f32 - from;
                        line[a + 1..b].iter_mut().for_each(|c| *c += 1.0);
                        line[b] += (to - b as f32).min(1.0);
                    }
                }
            }
            for (pixel, cover) in pixels.iter_mut().zip(&line) {
                *pixel = (cover * 255.0 / SUB as f32).round().min(255.0) as u8;
            }
        }
        out
    }
}

/// Which tile: an index into the levels and a column and row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TileId {
    pub level: u8,
    pub column: u16,
    pub row: u16,
}

impl TileId {
    pub fn zoom(self) -> f32 {
        LEVELS[usize::from(self.level)]
    }

    /// Side of the tile in world units.
    pub fn span(self) -> f32 {
        TILE / self.zoom()
    }

    pub fn corner(self) -> (f32, f32) {
        (
            f32::from(self.column) * self.span(),
            f32::from(self.row) * self.span(),
        )
    }
}

/// The tiles covering the window, drawn at most 15% larger than their pixels.
pub fn visible_tiles(camera: &Camera) -> Vec<TileId> {
    let zoom = camera.view.zoom;
    let level = LEVELS
        .iter()
        .position(|l| l * 1.15 >= zoom)
        .unwrap_or(LEVELS.len() - 1) as u8;
    let span = TILE / LEVELS[usize::from(level)];
    let last = (WORLD / span).ceil() as i32 - 1;
    let (ox, oy) = camera.origin();
    let range = |origin: f32, size: f32| {
        let first = ((-origin / zoom / span).floor() as i32).clamp(0, last);
        let end = (((size - origin) / zoom / span).floor() as i32).clamp(0, last);
        first..=end
    };
    let mut tiles = Vec::new();
    for row in range(oy, camera.height) {
        for column in range(ox, camera.width) {
            tiles.push(TileId {
                level,
                column: column as u16,
                row: row as u16,
            });
        }
    }
    tiles
}

// ---- pins -------------------------------------------------------------------

/// One city with servers.
#[derive(Debug, Clone, PartialEq)]
pub struct Pin {
    pub city_id: u32,
    pub city: String,
    pub country: String,
    pub code: String,
    pub x: f32,
    pub y: f32,
}

/// One pin per country and city, at the average of its servers' positions.
pub fn pins(servers: &[ListedServer]) -> Vec<Pin> {
    let mut groups = std::collections::BTreeMap::new();
    for place in servers.iter().filter_map(|s| s.locations.first()) {
        let key = (place.country.code.clone(), place.country.city.id);
        let group = groups.entry(key).or_insert((place, 0.0, 0.0, 0u32));
        group.1 += place.latitude;
        group.2 += place.longitude;
        group.3 += 1;
    }
    groups
        .into_values()
        .map(|(place, latitude, longitude, n)| {
            let (x, y) = project(latitude / f64::from(n), longitude / f64::from(n));
            Pin {
                city_id: place.country.city.id,
                city: place.country.city.name.clone(),
                country: place.country.name.clone(),
                code: place.country.code.clone(),
                x,
                y,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::{Place, PlaceCity, PlaceCountry};

    fn close(a: f32, b: f32) -> bool {
        (a - b).abs() < 0.01
    }

    #[test]
    fn projection() {
        let (x, y) = project(0.0, 0.0);
        assert!(close(x, 1000.0) && close(y, 1000.0));
        assert!(close(project(85.051_128, -180.0).1, 0.0));
        assert!(close(project(-90.0, 180.0).1, WORLD));
        assert!(project(50.0, 10.0).1 < 1000.0);
    }

    #[test]
    fn dragging_stops_at_the_edges() {
        let mut camera = Camera::new(800.0, 600.0, 0.0);
        camera.drag(1e6, 1e6);
        assert_eq!(camera.origin(), (0.0, 0.0));
        camera.drag(-1e6, -1e6);
        assert_eq!(camera.origin(), (800.0 - WORLD, 600.0 - WORLD));
    }

    #[test]
    fn wheel_keeps_the_point_under_the_cursor_and_respects_limits() {
        let mut camera = Camera::new(800.0, 600.0, 0.0);
        let world_at = |c: &Camera| {
            let (ox, oy) = c.origin();
            ((200.0 - ox) / c.view.zoom, (150.0 - oy) / c.view.zoom)
        };
        let before = world_at(&camera);
        camera.wheel(200.0, 150.0, 3.0);
        let after = world_at(&camera);
        assert!(camera.view.zoom > 1.5);
        assert!(close(before.0, after.0) && close(before.1, after.1));
        camera.wheel(200.0, 150.0, 100.0);
        assert_eq!(camera.view.zoom, MAX_ZOOM);
        camera.wheel(200.0, 150.0, -100.0);
        assert_eq!(camera.view.zoom, MIN_ZOOM);
    }

    #[test]
    fn buttons_step_between_whole_levels() {
        let mut camera = Camera::new(800.0, 600.0, 0.0);
        let finish = |c: &mut Camera| while c.advance(0.1) {};
        camera.wheel(400.0, 300.0, 1.0);
        for expected in [2.0, 3.0, 4.0, 4.0] {
            camera.step(1, None);
            finish(&mut camera);
            assert_eq!(camera.view.zoom, expected);
        }
        camera.step(-1, None);
        finish(&mut camera);
        assert_eq!(camera.view.zoom, 3.0);
    }

    #[test]
    fn glide_takes_its_time_and_then_stops() {
        let mut camera = Camera::new(800.0, 600.0, 200.0);
        let to = camera.view_of((500.0, 700.0), 2.0);
        camera.glide_to(to);
        assert!(camera.advance(0.4));
        assert!(!camera.advance(0.5));
        assert!(!camera.gliding());
        assert_eq!(camera.view, to);
        // The point sits in the middle of the area right of the card.
        let (ox, oy) = camera.origin();
        assert!(close(ox + 500.0 * 2.0, 500.0) && close(oy + 700.0 * 2.0, 300.0));
        camera.glide_to(to);
        assert!(!camera.gliding());
    }

    #[test]
    fn land_fill_is_even_odd() {
        let mut data = 2u32.to_le_bytes().to_vec();
        // A square of land with a square lake in it.
        for half in [2000i16, 1000] {
            data.extend(4u32.to_le_bytes());
            for (x, y) in [(-half, -half), (half, -half), (half, half), (-half, half)] {
                data.extend(x.to_le_bytes());
                data.extend(y.to_le_bytes());
            }
        }
        let land = Land::parse(&data).unwrap();
        // 100 pixels across 200 world units around the middle of the world.
        let image = land.rasterize(900.0, 900.0, 0.5, 100);
        let at = |x: usize, y: usize| image[y * 100 + x];
        assert_eq!(at(2, 2), 255);
        assert_eq!(at(50, 50), 0);
        assert_eq!(at(50, 20), 255);
        assert!(Land::parse(&data[..10]).is_none());
    }

    #[test]
    fn bundled_land_loads() {
        let land = Land::parse(include_bytes!("../../assets/land.bin")).unwrap();
        let world = land.rasterize(0.0, 0.0, 0.1, 200);
        let at = |lat, lon| {
            let (x, y) = project(lat, lon);
            world[(y * 0.1) as usize * 200 + (x * 0.1) as usize]
        };
        assert_eq!(at(50.0, 90.0), 255, "Siberia");
        assert_eq!(at(0.0, -140.0), 0, "Pacific");
    }

    #[test]
    fn tiles_cover_the_window() {
        let camera = Camera::new(1000.0, 700.0, 0.0);
        let tiles = visible_tiles(&camera);
        assert!(tiles.iter().all(|t| t.level == 0));
        assert_eq!(tiles.len(), 6);
    }

    #[test]
    fn one_pin_per_city() {
        let server = |city: u32, lat: f64| ListedServer {
            locations: vec![Place {
                latitude: lat,
                longitude: 10.0,
                country: PlaceCountry {
                    name: "Testland".into(),
                    code: "TL".into(),
                    city: PlaceCity {
                        id: city,
                        name: format!("City {city}"),
                    },
                },
            }],
            ..ListedServer::default()
        };
        let pins = pins(&[server(1, 10.0), server(1, 20.0), server(2, 0.0)]);
        assert_eq!(pins.len(), 2);
        assert_eq!((pins[0].x, pins[0].y), project(15.0, 10.0));
    }
}
