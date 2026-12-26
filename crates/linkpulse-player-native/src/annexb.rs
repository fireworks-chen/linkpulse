//! Pure-Rust Annex-B NALU parser and AVCC/HVCC 4-byte length-prefix converter.
//!
//! Handles both 3-byte (`00 00 01`) and 4-byte (`00 00 00 01`) Annex-B start codes,
//! H.264 SPS/PPS extraction, HEVC VPS/SPS/PPS extraction, and conversion of VCL/SEI
//! NALUs into 4-byte big-endian length-prefixed buffers suitable for VideoToolbox
//! `CMBlockBuffer` / `CMSampleBuffer`.

use crate::NativeVideoCodec;

/// H.264 NALU type constants (`header_byte & 0x1F`).
pub const H264_NAL_SLICE: u8 = 1;
pub const H264_NAL_IDR_SLICE: u8 = 5;
pub const H264_NAL_SEI: u8 = 6;
pub const H264_NAL_SPS: u8 = 7;
pub const H264_NAL_PPS: u8 = 8;
pub const H264_NAL_AUD: u8 = 9;

/// HEVC (H.265) NALU type constants (`(header_byte >> 1) & 0x3F`).
pub const HEVC_NAL_TRAIL_N: u8 = 0;
pub const HEVC_NAL_TRAIL_R: u8 = 1;
pub const HEVC_NAL_BLA_W_LP: u8 = 16;
pub const HEVC_NAL_IDR_W_RADL: u8 = 19;
pub const HEVC_NAL_IDR_N_LP: u8 = 20;
pub const HEVC_NAL_CRA_NUT: u8 = 21;
pub const HEVC_NAL_VPS: u8 = 32;
pub const HEVC_NAL_SPS: u8 = 33;
pub const HEVC_NAL_PPS: u8 = 34;
pub const HEVC_NAL_AUD: u8 = 35;
pub const HEVC_NAL_PREFIX_SEI: u8 = 39;
pub const HEVC_NAL_SUFFIX_SEI: u8 = 40;

/// A single NALU slice extracted from an Annex-B bitstream (start code stripped).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AnnexBNalu<'a> {
    pub data: &'a [u8],
    pub start_code_len: usize,
}

impl<'a> AnnexBNalu<'a> {
    /// Returns the 5-bit H.264 NALU type, or `None` if the NALU is empty.
    #[inline]
    pub fn h264_type(&self) -> Option<u8> {
        self.data.first().map(|b| b & 0x1F)
    }

    /// Returns the 6-bit HEVC NALU type, or `None` if the NALU is shorter than 2 bytes.
    #[inline]
    pub fn hevc_type(&self) -> Option<u8> {
        if self.data.len() < 2 {
            None
        } else {
            Some((self.data[0] >> 1) & 0x3F)
        }
    }
}

/// Structured breakdown of an Annex-B access unit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedAccessUnit<'a> {
    pub codec: NativeVideoCodec,
    pub vps: Vec<&'a [u8]>,
    pub sps: Vec<&'a [u8]>,
    pub pps: Vec<&'a [u8]>,
    /// Non-parameter-set, non-AUD NALUs (VCL slices + SEI) ready for AVCC/HVCC framing.
    pub sample_nalus: Vec<&'a [u8]>,
    pub has_idr: bool,
}

impl<'a> ParsedAccessUnit<'a> {
    /// Returns true if this access unit contains a complete set of codec parameter sets.
    pub fn has_complete_parameter_sets(&self) -> bool {
        match self.codec {
            NativeVideoCodec::H264 => !self.sps.is_empty() && !self.pps.is_empty(),
            NativeVideoCodec::Hevc => {
                !self.vps.is_empty() && !self.sps.is_empty() && !self.pps.is_empty()
            }
            NativeVideoCodec::Av1 => true,
        }
    }

    /// Converts all `sample_nalus` into a 4-byte big-endian length-prefixed AVCC/HVCC payload.
    pub fn to_length_prefixed_sample(&self) -> Vec<u8> {
        nalus_to_length_prefixed(&self.sample_nalus)
    }
}

/// Finds the next Annex-B start code (`00 00 01` or `00 00 00 01`) starting at or after `from`.
/// Returns `(start_offset, start_code_len)`.
fn find_start_code(data: &[u8], from: usize) -> Option<(usize, usize)> {
    let len = data.len();
    if from + 3 > len {
        return None;
    }

    let mut i = from;
    while i + 3 <= len {
        if data[i] == 0x00 && data[i + 1] == 0x00 {
            if data[i + 2] == 0x01 {
                return Some((i, 3));
            }
            if i + 4 <= len && data[i + 2] == 0x00 && data[i + 3] == 0x01 {
                return Some((i, 4));
            }
        }
        i += 1;
    }
    None
}

/// Splits an Annex-B byte buffer into individual NALUs with start codes removed.
///
/// Supports mixed 3-byte (`00 00 01`) and 4-byte (`00 00 00 01`) start codes as well as
/// leading `zero_byte` padding before a start code.
pub fn parse_annex_b_nalus(data: &[u8]) -> Vec<AnnexBNalu<'_>> {
    let mut nalus = Vec::new();
    let Some((mut sc_pos, mut sc_len)) = find_start_code(data, 0) else {
        return nalus;
    };

    loop {
        let nalu_start = sc_pos + sc_len;
        match find_start_code(data, nalu_start) {
            Some((next_pos, next_len)) => {
                // Trim trailing zero_byte padding immediately preceding a 3-byte start code
                // (e.g., 0x00 0x00 0x00 0x00 0x01 where extra 0x00 bytes belong to Annex-B framing).
                let mut nalu_end = next_pos;
                while nalu_end > nalu_start && data[nalu_end - 1] == 0x00 {
                    nalu_end -= 1;
                }
                if nalu_end > nalu_start {
                    nalus.push(AnnexBNalu {
                        data: &data[nalu_start..nalu_end],
                        start_code_len: sc_len,
                    });
                }
                sc_pos = next_pos;
                sc_len = next_len;
            }
            None => {
                if nalu_start < data.len() {
                    nalus.push(AnnexBNalu {
                        data: &data[nalu_start..],
                        start_code_len: sc_len,
                    });
                }
                break;
            }
        }
    }

    nalus
}

/// Parses an Annex-B access unit into codec parameter sets and sample NALUs.
pub fn parse_access_unit(codec: NativeVideoCodec, data: &[u8]) -> ParsedAccessUnit<'_> {
    let mut unit = ParsedAccessUnit {
        codec,
        vps: Vec::new(),
        sps: Vec::new(),
        pps: Vec::new(),
        sample_nalus: Vec::new(),
        has_idr: false,
    };

    if codec == NativeVideoCodec::Av1 {
        if !data.is_empty() {
            unit.sample_nalus.push(data);
        }
        return unit;
    }

    for nalu in parse_annex_b_nalus(data) {
        match codec {
            NativeVideoCodec::H264 => {
                let Some(nal_type) = nalu.h264_type() else {
                    continue;
                };
                match nal_type {
                    H264_NAL_SPS => unit.sps.push(nalu.data),
                    H264_NAL_PPS => unit.pps.push(nalu.data),
                    H264_NAL_AUD => {}
                    H264_NAL_IDR_SLICE => {
                        unit.has_idr = true;
                        unit.sample_nalus.push(nalu.data);
                    }
                    _ => unit.sample_nalus.push(nalu.data),
                }
            }
            NativeVideoCodec::Hevc => {
                let Some(nal_type) = nalu.hevc_type() else {
                    continue;
                };
                match nal_type {
                    HEVC_NAL_VPS => unit.vps.push(nalu.data),
                    HEVC_NAL_SPS => unit.sps.push(nalu.data),
                    HEVC_NAL_PPS => unit.pps.push(nalu.data),
                    HEVC_NAL_AUD => {}
                    HEVC_NAL_BLA_W_LP..=HEVC_NAL_CRA_NUT => {
                        unit.has_idr = true;
                        unit.sample_nalus.push(nalu.data);
                    }
                    _ => unit.sample_nalus.push(nalu.data),
                }
            }
            NativeVideoCodec::Av1 => {}
        }
    }

    unit
}

/// Extracted H.264 parameter sets `(sps_list, pps_list)`.
pub type H264ParameterSets<'a> = (Vec<&'a [u8]>, Vec<&'a [u8]>);

/// Extracted HEVC parameter sets `(vps_list, sps_list, pps_list)`.
pub type HevcParameterSets<'a> = (Vec<&'a [u8]>, Vec<&'a [u8]>, Vec<&'a [u8]>);

/// Extracts H.264 `(sps_list, pps_list)` from an Annex-B buffer.
pub fn extract_h264_parameter_sets(data: &[u8]) -> H264ParameterSets<'_> {
    let unit = parse_access_unit(NativeVideoCodec::H264, data);
    (unit.sps, unit.pps)
}

/// Extracts HEVC `(vps_list, sps_list, pps_list)` from an Annex-B buffer.
pub fn extract_hevc_parameter_sets(data: &[u8]) -> HevcParameterSets<'_> {
    let unit = parse_access_unit(NativeVideoCodec::Hevc, data);
    (unit.vps, unit.sps, unit.pps)
}

/// Encodes a slice of raw NALUs (without start codes) into 4-byte big-endian length-prefixed
/// AVCC/HVCC format.
pub fn nalus_to_length_prefixed(nalus: &[&[u8]]) -> Vec<u8> {
    let total_len: usize = nalus.iter().map(|n| 4 + n.len()).sum();
    let mut out = Vec::with_capacity(total_len);
    for nalu in nalus {
        if nalu.is_empty() {
            continue;
        }
        let len_be = (nalu.len() as u32).to_be_bytes();
        out.extend_from_slice(&len_be);
        out.extend_from_slice(nalu);
    }
    out
}

/// Converts an Annex-B access unit directly into a 4-byte length-prefixed AVCC/HVCC sample
/// buffer (excluding parameter sets and AUD NALUs).
pub fn annex_b_to_length_prefixed(codec: NativeVideoCodec, data: &[u8]) -> Vec<u8> {
    parse_access_unit(codec, data).to_length_prefixed_sample()
}
