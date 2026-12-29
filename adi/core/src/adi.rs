//! Apple's ADI calls. Messages are big-endian; pointers are addresses in the emulated machine.

use crate::session::{Error, Session};
use crate::system::Host;

const INITIALIZE: u32 = 0x12DB_31C5;
const IS_PROVISIONED: u32 = 0xB0ED_A7AF;
const PROVISIONING_START: u32 = 0x716B_D86C;
const PROVISIONING_END: u32 = 0x0B2B_3196;
const SESSION_DESTROY: u32 = 0x55A6_37C0;
const SET_ROUTING: u32 = 0x632B_8D6E;
const GET_ROUTING: u32 = 0x85FE_63B0;
const SYNCHRONIZE: u32 = 0xA549_51EC;
const REQUEST_OTP: u32 = 0xCFE0_B46A;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Begin {
    pub cpim: Vec<u8>,
    pub session: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Otp {
    pub mid: Vec<u8>,
    pub otp: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sync {
    pub mid: Vec<u8>,
    pub srm: Vec<u8>,
}

#[derive(Default)]
struct Message(Vec<u8>);

impl Message {
    fn n64(mut self, v: u64) -> Self {
        self.0.extend(v.to_be_bytes());
        self
    }

    fn n32(mut self, v: u32) -> Self {
        self.0.extend(v.to_be_bytes());
        self
    }

    fn data(self, (at, len): (u64, u32)) -> Self {
        self.n64(at).n32(len)
    }
}

fn ok(result: i32) -> Result<(), Error> {
    if result < 0 { Err(Error::Adi(result)) } else { Ok(()) }
}

impl Session {
    /// Loads the library and initializes it.
    pub fn start(library: &[u8], host: Host) -> Result<Session, Error> {
        let mut s = Session::new(library, host)?;
        ok(s.dispatch(INITIALIZE, &[])?)?;
        Ok(s)
    }

    fn cell(&mut self) -> Result<u64, Error> {
        self.scratch(&[], 8)
    }

    fn input(&mut self, data: &[u8]) -> Result<(u64, u32), Error> {
        Ok((self.scratch(data, 16)?, data.len() as u32))
    }

    pub fn is_provisioned(&mut self, dsid: i64) -> Result<i32, Error> {
        self.dispatch(IS_PROVISIONED, &Message::default().n64(dsid as u64).0)
    }

    /// Answers Apple's `spim` with a `cpim`; the session goes on with `end`.
    pub fn begin(&mut self, dsid: i64, spim: &[u8]) -> Result<Begin, Error> {
        let spim = self.input(spim)?;
        let (at, len, session) = (self.cell()?, self.cell()?, self.cell()?);
        let m = Message::default().n64(dsid as u64).data(spim).n64(at).n64(len).n64(session);
        ok(self.dispatch(PROVISIONING_START, &m.0)?)?;
        Ok(Begin { cpim: self.answer(at, len)?, session: self.u32(session)? })
    }

    pub fn end(&mut self, session: u32, ptm: &[u8], tk: &[u8]) -> Result<(), Error> {
        let (ptm, tk) = (self.input(ptm)?, self.input(tk)?);
        ok(self.dispatch(PROVISIONING_END, &Message::default().n32(session).data(ptm).data(tk).0)?)
    }

    pub fn destroy(&mut self, session: u32) -> Result<(), Error> {
        ok(self.dispatch(SESSION_DESTROY, &Message::default().n32(session).0)?)
    }

    pub fn otp(&mut self, dsid: i64) -> Result<Otp, Error> {
        let (mid, mid_len, otp, otp_len) = (self.cell()?, self.cell()?, self.cell()?, self.cell()?);
        let m = Message::default().n64(dsid as u64).n64(mid).n64(mid_len).n64(otp).n64(otp_len);
        ok(self.dispatch(REQUEST_OTP, &m.0)?)?;
        Ok(Otp { mid: self.answer(mid, mid_len)?, otp: self.answer(otp, otp_len)? })
    }

    pub fn sync(&mut self, dsid: i64, sim: &[u8]) -> Result<Sync, Error> {
        let sim = self.input(sim)?;
        let (mid, mid_len, srm, srm_len) = (self.cell()?, self.cell()?, self.cell()?, self.cell()?);
        let m = Message::default().n64(dsid as u64).data(sim);
        let m = m.n64(mid).n64(mid_len).n64(srm).n64(srm_len);
        ok(self.dispatch(SYNCHRONIZE, &m.0)?)?;
        Ok(Sync { mid: self.answer(mid, mid_len)?, srm: self.answer(srm, srm_len)? })
    }

    pub fn set_routing(&mut self, dsid: i64, routing: u64) -> Result<(), Error> {
        ok(self.dispatch(SET_ROUTING, &Message::default().n64(dsid as u64).n64(routing).0)?)
    }

    pub fn routing(&mut self, dsid: i64) -> Result<u64, Error> {
        let to = self.cell()?;
        ok(self.dispatch(GET_ROUTING, &Message::default().n64(dsid as u64).n64(to).0)?)?;
        self.u64(to)
    }
}
