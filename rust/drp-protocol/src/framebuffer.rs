// SPDX-License-Identifier: Apache-2.0
//! Framebuffer canvas: BGRA8888 pixels with dirty-tile tracking.
//!
//! The canvas is the single source of truth for what the viewer shows. Every
//! decoded rectangle writes into it and marks the touched 64×64 tiles dirty;
//! the renderer drains dirty tiles and uploads only those regions.

/// Tile edge in pixels.
pub const TILE_SIZE: usize = 64;

/// A rectangle in framebuffer coordinates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rect {
    pub x: usize,
    pub y: usize,
    pub width: usize,
    pub height: usize,
}

impl Rect {
    pub fn new(x: usize, y: usize, width: usize, height: usize) -> Self {
        Self {
            x,
            y,
            width,
            height,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.width == 0 || self.height == 0
    }

    pub fn right(&self) -> usize {
        self.x + self.width
    }

    pub fn bottom(&self) -> usize {
        self.y + self.height
    }

    pub fn intersect(&self, other: &Rect) -> Option<Rect> {
        let x0 = self.x.max(other.x);
        let y0 = self.y.max(other.y);
        let x1 = self.right().min(other.right());
        let y1 = self.bottom().min(other.bottom());
        if x0 >= x1 || y0 >= y1 {
            None
        } else {
            Some(Rect::new(x0, y0, x1 - x0, y1 - y0))
        }
    }
}

/// A dirty tile region ready for upload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TileUpdate {
    pub x: usize,
    pub y: usize,
    pub width: usize,
    pub height: usize,
    /// Tightly packed BGRA8888 rows for this tile.
    pub bgra: Vec<u8>,
}

/// BGRA8888 framebuffer.
#[derive(Debug, Clone)]
pub struct Framebuffer {
    width: usize,
    height: usize,
    pixels: Vec<u8>,
    tiles_x: usize,
    tiles_y: usize,
    dirty: Vec<bool>,
    any_dirty: bool,
}

impl Framebuffer {
    pub fn new(width: usize, height: usize) -> Self {
        let tiles_x = width.div_ceil(TILE_SIZE);
        let tiles_y = height.div_ceil(TILE_SIZE);
        Self {
            width,
            height,
            pixels: vec![0u8; width * height * 4],
            tiles_x,
            tiles_y,
            dirty: vec![false; tiles_x * tiles_y],
            any_dirty: false,
        }
    }

    pub fn width(&self) -> usize {
        self.width
    }

    pub fn height(&self) -> usize {
        self.height
    }

    pub fn pixels(&self) -> &[u8] {
        &self.pixels
    }

    /// Resize the canvas, discarding contents and marking everything dirty.
    pub fn resize(&mut self, width: usize, height: usize) {
        if width == self.width && height == self.height {
            return;
        }
        self.width = width;
        self.height = height;
        self.pixels = vec![0u8; width * height * 4];
        self.tiles_x = width.div_ceil(TILE_SIZE);
        self.tiles_y = height.div_ceil(TILE_SIZE);
        self.dirty = vec![true; self.tiles_x * self.tiles_y];
        self.any_dirty = true;
    }

    /// Write one BGRA pixel, bounds-checked.
    #[inline]
    pub fn put_pixel(&mut self, x: usize, y: usize, bgra: [u8; 4]) {
        if x >= self.width || y >= self.height {
            return;
        }
        let i = (y * self.width + x) * 4;
        self.pixels[i..i + 4].copy_from_slice(&bgra);
    }

    /// Copy a row of BGRA pixels starting at (x, y).
    pub fn put_row(&mut self, x: usize, y: usize, row: &[u8]) {
        if y >= self.height || x >= self.width {
            return;
        }
        let n = row.len().min((self.width - x) * 4);
        let i = (y * self.width + x) * 4;
        self.pixels[i..i + n].copy_from_slice(&row[..n]);
    }

    /// Copy a rectangle of BGRA pixels from a tightly packed source.
    pub fn put_rect(&mut self, x: usize, y: usize, w: usize, h: usize, src: &[u8]) {
        let stride = w * 4;
        for row in 0..h {
            if row * stride + stride > src.len() {
                break;
            }
            self.put_row(x, y + row, &src[row * stride..(row + 1) * stride]);
        }
    }

    /// Copy pixels within the framebuffer (CopyRect).
    pub fn copy_rect(
        &mut self,
        src_x: usize,
        src_y: usize,
        dst_x: usize,
        dst_y: usize,
        w: usize,
        h: usize,
    ) {
        if w == 0 || h == 0 {
            return;
        }
        // Clamp to the canvas.
        let w = w
            .min(self.width.saturating_sub(dst_x))
            .min(self.width.saturating_sub(src_x));
        let h = h
            .min(self.height.saturating_sub(dst_y))
            .min(self.height.saturating_sub(src_y));
        if w == 0 || h == 0 {
            return;
        }
        let mut tmp = vec![0u8; w * h * 4];
        for row in 0..h {
            let si = ((src_y + row) * self.width + src_x) * 4;
            tmp[row * w * 4..(row + 1) * w * 4].copy_from_slice(&self.pixels[si..si + w * 4]);
        }
        for row in 0..h {
            let di = ((dst_y + row) * self.width + dst_x) * 4;
            self.pixels[di..di + w * 4].copy_from_slice(&tmp[row * w * 4..(row + 1) * w * 4]);
        }
    }

    /// Mark every tile overlapping `rect` dirty.
    pub fn mark_dirty(&mut self, rect: Rect) {
        if rect.is_empty() {
            return;
        }
        let x0 = rect.x.min(self.width) / TILE_SIZE;
        let y0 = rect.y.min(self.height) / TILE_SIZE;
        let x1 = (rect.right().min(self.width).saturating_sub(1)) / TILE_SIZE;
        let y1 = (rect.bottom().min(self.height).saturating_sub(1)) / TILE_SIZE;
        for ty in y0..=y1 {
            for tx in x0..=x1 {
                if tx < self.tiles_x && ty < self.tiles_y {
                    self.dirty[ty * self.tiles_x + tx] = true;
                    self.any_dirty = true;
                }
            }
        }
    }

    /// Mark the whole canvas dirty.
    pub fn mark_all_dirty(&mut self) {
        self.dirty.fill(true);
        self.any_dirty = true;
    }

    pub fn has_dirty(&self) -> bool {
        self.any_dirty
    }

    /// Drain dirty tiles: returns the changed regions and clears the flags.
    pub fn take_dirty_tiles(&mut self) -> Vec<TileUpdate> {
        if !self.any_dirty {
            return Vec::new();
        }
        let mut out = Vec::new();
        for ty in 0..self.tiles_y {
            for tx in 0..self.tiles_x {
                let idx = ty * self.tiles_x + tx;
                if !self.dirty[idx] {
                    continue;
                }
                self.dirty[idx] = false;
                let x = tx * TILE_SIZE;
                let y = ty * TILE_SIZE;
                let w = TILE_SIZE.min(self.width - x);
                let h = TILE_SIZE.min(self.height - y);
                let mut bgra = Vec::with_capacity(w * h * 4);
                for row in 0..h {
                    let i = ((y + row) * self.width + x) * 4;
                    bgra.extend_from_slice(&self.pixels[i..i + w * 4]);
                }
                out.push(TileUpdate {
                    x,
                    y,
                    width: w,
                    height: h,
                    bgra,
                });
            }
        }
        self.any_dirty = false;
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn put_pixel_and_dirty_tiles() {
        let mut fb = Framebuffer::new(200, 200);
        assert!(!fb.has_dirty());
        fb.put_pixel(10, 10, [1, 2, 3, 255]);
        fb.mark_dirty(Rect::new(10, 10, 1, 1));
        assert!(fb.has_dirty());
        let tiles = fb.take_dirty_tiles();
        assert_eq!(tiles.len(), 1);
        assert_eq!((tiles[0].x, tiles[0].y), (0, 0));
        assert_eq!(tiles[0].width, 64);
        assert_eq!(tiles[0].height, 64);
        let off = (10 * 64 + 10) * 4;
        assert_eq!(&tiles[0].bgra[off..off + 4], &[1, 2, 3, 255]);
        assert!(!fb.has_dirty());
    }

    #[test]
    fn tile_spanning_marks_multiple() {
        let mut fb = Framebuffer::new(200, 200);
        fb.mark_dirty(Rect::new(60, 60, 10, 10));
        let tiles = fb.take_dirty_tiles();
        assert_eq!(tiles.len(), 4);
    }

    #[test]
    fn copy_rect_overlapping_is_safe() {
        let mut fb = Framebuffer::new(4, 4);
        for y in 0..4 {
            for x in 0..4 {
                fb.put_pixel(x, y, [x as u8, y as u8, 0, 255]);
            }
        }
        fb.copy_rect(0, 0, 1, 1, 3, 3);
        let px = |x: usize, y: usize| (y * 4 + x) * 4;
        assert_eq!(&fb.pixels()[px(1, 1)..px(1, 1) + 2], &[0, 0]);
        assert_eq!(&fb.pixels()[px(2, 2)..px(2, 2) + 2], &[1, 1]);
    }

    #[test]
    fn resize_marks_everything_dirty() {
        let mut fb = Framebuffer::new(100, 100);
        fb.take_dirty_tiles();
        fb.resize(300, 300);
        assert!(fb.has_dirty());
        assert_eq!(fb.take_dirty_tiles().len(), 25);
    }

    #[test]
    fn rect_intersect() {
        let a = Rect::new(0, 0, 10, 10);
        let b = Rect::new(5, 5, 10, 10);
        assert_eq!(a.intersect(&b), Some(Rect::new(5, 5, 5, 5)));
        assert_eq!(a.intersect(&Rect::new(20, 20, 5, 5)), None);
    }
}
