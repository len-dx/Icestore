//! The emulated machine's memory: 4 KiB pages, made when first written.

use std::cell::Cell;
use std::collections::HashMap;

pub const PAGE: u64 = 0x1000;
const CACHE: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fault {
    pub address: u64,
    pub write: bool,
}

struct Page {
    data: [u8; PAGE as usize],
    code: bool,
}

pub struct Memory {
    regions: Vec<(u64, u64)>,
    index: HashMap<u64, u32>,
    pages: Vec<Box<Page>>,
    cache: [Cell<(u64, u32)>; CACHE],
    code_version: u64,
}

impl Default for Memory {
    fn default() -> Self {
        Self::new()
    }
}

macro_rules! typed {
    ($read:ident, $write:ident, $t:ty, $n:expr) => {
        #[inline]
        pub fn $read(&self, a: u64) -> Result<$t, Fault> {
            let at = (a % PAGE) as usize;
            if at + $n <= PAGE as usize
                && let Some(i) = self.find(a / PAGE)
            {
                let mut b = [0; $n];
                b.copy_from_slice(&self.pages[i].data[at..at + $n]);
                return Ok(<$t>::from_le_bytes(b));
            }
            let mut b = [0; $n];
            self.read(a, &mut b)?;
            Ok(<$t>::from_le_bytes(b))
        }

        #[inline]
        pub fn $write(&mut self, a: u64, v: $t) -> Result<(), Fault> {
            let at = (a % PAGE) as usize;
            if at + $n <= PAGE as usize
                && let Some(i) = self.find(a / PAGE)
                && !self.pages[i].code
            {
                self.pages[i].data[at..at + $n].copy_from_slice(&v.to_le_bytes());
                return Ok(());
            }
            self.write(a, &v.to_le_bytes())
        }
    };
}

impl Memory {
    pub fn new() -> Self {
        Self {
            regions: Vec::new(),
            index: HashMap::new(),
            pages: Vec::new(),
            cache: [const { Cell::new((u64::MAX, 0)) }; CACHE],
            code_version: 0,
        }
    }

    /// Makes `len` bytes from `start` usable, zero-filled. Both are rounded out to pages.
    pub fn map(&mut self, start: u64, len: u64) -> Result<(), Fault> {
        let bad = Fault { address: start, write: true };
        let first = start / PAGE;
        let end = start.checked_add(len).ok_or(bad)?.div_ceil(PAGE);
        if len == 0 || self.regions.iter().any(|&(a, b)| first < b && a < end) {
            return Err(bad);
        }
        self.regions.push((first, end));
        Ok(())
    }

    #[inline]
    fn find(&self, page: u64) -> Option<usize> {
        let slot = &self.cache[page as usize % CACHE];
        let (cached, i) = slot.get();
        if cached == page {
            return Some(i as usize);
        }
        let i = *self.index.get(&page)?;
        slot.set((page, i));
        Some(i as usize)
    }

    fn mapped(&self, page: u64) -> bool {
        self.regions.iter().any(|&(a, b)| a <= page && page < b)
    }

    fn check(&self, a: u64, len: usize, write: bool) -> Result<(), Fault> {
        if len == 0 {
            return Ok(());
        }
        let last = a.checked_add(len as u64 - 1).ok_or(Fault { address: a, write })?;
        for page in a / PAGE..=last / PAGE {
            if self.find(page).is_none() && !self.mapped(page) {
                return Err(Fault { address: a.max(page * PAGE), write });
            }
        }
        Ok(())
    }

    pub fn read(&self, a: u64, out: &mut [u8]) -> Result<(), Fault> {
        self.check(a, out.len(), false)?;
        let mut done = 0;
        while done < out.len() {
            let here = a + done as u64;
            let at = (here % PAGE) as usize;
            let n = (out.len() - done).min(PAGE as usize - at);
            match self.find(here / PAGE) {
                Some(i) => out[done..done + n].copy_from_slice(&self.pages[i].data[at..at + n]),
                None => out[done..done + n].fill(0),
            }
            done += n;
        }
        Ok(())
    }

    /// Writes all of `data`, or nothing when some of it is not mapped.
    pub fn write(&mut self, a: u64, data: &[u8]) -> Result<(), Fault> {
        self.check(a, data.len(), true)?;
        let mut done = 0;
        while done < data.len() {
            let here = a + done as u64;
            let at = (here % PAGE) as usize;
            let n = (data.len() - done).min(PAGE as usize - at);
            let i = self.page(here / PAGE);
            if self.pages[i].code {
                self.pages[i].code = false;
                self.code_version += 1;
            }
            self.pages[i].data[at..at + n].copy_from_slice(&data[done..done + n]);
            done += n;
        }
        Ok(())
    }

    fn page(&mut self, page: u64) -> usize {
        if let Some(i) = self.find(page) {
            return i;
        }
        self.index.insert(page, self.pages.len() as u32);
        self.pages.push(Box::new(Page { data: [0; PAGE as usize], code: false }));
        self.pages.len() - 1
    }

    pub fn bytes(&self, a: u64, len: usize) -> Result<Vec<u8>, Fault> {
        self.check(a, len, false)?;
        let mut out = vec![0; len];
        self.read(a, &mut out)?;
        Ok(out)
    }

    /// Notes that instructions were decoded from these bytes: writing there changes `code_version`.
    pub(crate) fn mark_code(&mut self, a: u64, len: usize) {
        for page in a / PAGE..=(a + len as u64 - 1) / PAGE {
            let i = self.page(page);
            self.pages[i].code = true;
        }
    }

    pub(crate) fn code_version(&self) -> u64 {
        self.code_version
    }

    /// Every page that was ever written, in address order.
    pub(crate) fn touched(&self) -> Vec<(u64, &[u8])> {
        let mut out: Vec<_> =
            self.index.iter().map(|(&p, &i)| (p * PAGE, &self.pages[i as usize].data[..])).collect();
        out.sort_unstable_by_key(|x| x.0);
        out
    }

    typed!(r8, w8, u8, 1);
    typed!(r16, w16, u16, 2);
    typed!(r32, w32, u32, 4);
    typed!(r64, w64, u64, 8);
    typed!(r128, w128, u128, 16);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_across_page_boundary() {
        let mut m = Memory::new();
        m.map(0x1000, 0x2000).unwrap();
        m.w64(0x1FFC, 0x1122_3344_5566_7788).unwrap();
        assert_eq!(m.r64(0x1FFC).unwrap(), 0x1122_3344_5566_7788);
        assert_eq!(m.r32(0x2000).unwrap(), 0x1122_3344);
        assert_eq!(m.r8(0x1000).unwrap(), 0);
    }

    #[test]
    fn write_to_unmapped_reports_address() {
        let mut m = Memory::new();
        m.map(0x1000, 0x1000).unwrap();
        assert_eq!(m.w64(0x1FFC, u64::MAX), Err(Fault { address: 0x2000, write: true }));
        assert_eq!(m.r32(0x1FFC).unwrap(), 0, "nothing is written when a part is unmapped");
        assert_eq!(m.r8(0), Err(Fault { address: 0, write: false }));
        assert!(m.r64(u64::MAX - 2).is_err());
    }

    #[test]
    fn overlapping_map_is_refused() {
        let mut m = Memory::new();
        m.map(0x1000, 0x2000).unwrap();
        assert!(m.map(0x2800, 0x1000).is_err());
        assert!(m.map(0x3000, 0x1000).is_ok());
        assert!(m.map(u64::MAX, 2).is_err());
    }
}
