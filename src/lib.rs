/// TODO: check override.

pub mod error;

use std::{fmt::{Debug, Display}, ops::Range, str::FromStr, u8};

use eio::FromBytes;
use enum_as_inner::EnumAsInner;
use iso7816_tlv::simple::{Tag, Tlv};
use error::Error;
use num::{traits::ToBytes, PrimInt};
use serde::{Deserialize, Serialize};

const DEFAULT_NON_EMPTY: bool = false;
const DEFAULT_EXACT: bool = false;
const DEFAULT_MAX_SIZE: u8 = u8::MAX;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReprType {
    I8,
    U8,
    I16,
    U16,
    I32,
    U32,
    Data,
    String,
    Bool,
}

impl ReprType {
    pub fn is_num(&self) -> bool {
        match self {
            Self::I8 => true,
            Self::U8 => true,
            Self::I16 => true,
            Self::U16 => true,
            Self::I32 => true,
            Self::U32 => true,
            _ => false,
        }
    }

    pub fn is_signed(&self) -> bool {
        match self {
            Self::I8 => true,
            Self::I16 => true,
            Self::I32 => true,
            _ => false,
        }
    }
}

#[derive(Clone)]
pub struct Descriptor {
    tag: u8,
    name: String,
    repr_type: ReprType,

    range: Range<i64>,
    enum_map: Option<Vec<(i32, String)>>,

    max_size: u8,
    exact: bool,
    non_empty: bool,

    subtags_map: Option<Vec<(u8, String)>>,

    display_override_fn: Option<fn(&TlvReprValue) -> String>,
    parse_override_fn: Option<fn(Option<u8>, &str) -> Result<Vec<u8>, String>>,
    usage_override: Option<(String, String)>,
}

impl PartialEq for Descriptor {
    fn eq(&self, other: &Self) -> bool {
        if self.tag != other.tag {
            return false;
        }
        if self.name != other.name {
            return false;
        }
        if self.repr_type != other.repr_type {
            return false;
        }
        if self.range != other.range {
            return false;
        }
        if self.max_size != other.max_size {
            return false;
        }
        if self.exact != other.exact {
            return false;
        }
        if self.non_empty != other.non_empty {
            return false;
        }
        if self.subtags_map != other.subtags_map {
            return false;
        }
        if self.enum_map != other.enum_map {
            return false;
        }

        return true;
    }
}

impl Default for Descriptor {
    fn default() -> Self {
        Self {
            name: String::new(),
            repr_type: ReprType::U8,
            tag: 0,
            exact: DEFAULT_EXACT,
            max_size: DEFAULT_MAX_SIZE,
            range: i64::MIN..i64::MAX,
            non_empty: DEFAULT_NON_EMPTY,
            enum_map: None,
            subtags_map: None,
            display_override_fn: None,
            parse_override_fn: None,
            usage_override: None,
        }
    }
}

fn _get_range_by_type<T>() -> Range<i64>
    where T: PrimInt,
{
    T::min_value().to_i64().unwrap()..T::max_value().to_i64().unwrap()
}

fn _get_default_range_by_repr_type(repr_type: ReprType) -> Range<i64> {
    match repr_type {
        ReprType::I8 => _get_range_by_type::<i8>(),
        ReprType::U8 => _get_range_by_type::<u8>(),
        ReprType::I16 => _get_range_by_type::<i16>(),
        ReprType::U16 => _get_range_by_type::<u16>(),
        ReprType::I32 => _get_range_by_type::<i32>(),
        ReprType::U32 => _get_range_by_type::<u32>(),
        _ => _get_range_by_type::<u8>(),
    }
}

impl Descriptor {
    pub fn new(name: &str, tag: u8, repr_type: ReprType) -> Self {
        Self {
            name: name.to_string(),
            tag: tag,
            repr_type: repr_type,
            range: _get_default_range_by_repr_type(repr_type),
            ..Default::default()
        }
    }

    pub fn name<'a>(&'a self) -> &'a str {&self.name}

    pub fn get_type_as_string(&self) -> String {
        if self.is_enum() {
            format!("Enum({:?})", self.repr_type)
        } else {
            format!("{:?}", self.repr_type)
        }
    }

    pub fn get_usage(&self) -> String {
        let subtag_prefix: String = if self.is_subtag_used() {
            format!("<SUBTAG>:")
        } else {
            String::new()
        };

        let mut attributes: Vec<String> = Vec::new();

        if let Some(subtags_map) = &self.subtags_map {
            attributes.push(format!("subtags: {}", _format_map(subtags_map, " ")));
        }

        if let Some(usage_override) = &self.usage_override {
            let attributes_str = _format_iter(attributes.iter(), ", ");
            let override_usage_sep = if usage_override.1.is_empty() {
                ""
            } else {
                ", "
            };
            return format!("{}={}<{}> {}{override_usage_sep}{attributes_str}",
                self._get_cli_name(), subtag_prefix, usage_override.0, usage_override.1);
        }

        if self.repr_type.is_num() {
            if let Some(enum_map) = &self.enum_map {
                attributes.push(format!("values: {}", _format_map(enum_map, " ")));
            } else if _get_default_range_by_repr_type(self.repr_type) != self.range {
                attributes.push(format!("{:?}", self.range));
            }
        } else if ReprType::Data == self.repr_type || ReprType::String == self.repr_type {
            if self.exact {
                attributes.push(format!("exactly {}", self.max_size));
            } else if self.max_size != DEFAULT_MAX_SIZE {
                attributes.push(format!("max size {}", self.max_size));
            }

            if self.non_empty {
                attributes.push("non empty".to_string());
            }
        }

        let attributes_str = _format_iter(attributes.iter(), ", ");

        format!("{}={}<{}> {}", self._get_cli_name(), subtag_prefix, self.get_type_as_string(), attributes_str)
    }

    pub fn get_enum_name(&self, k: i32) -> Result<String, Error> {
        let map = self.enum_map.as_ref().ok_or(Error::DescriptorDoesNotHaveEnumMap)?;
        let val = map.iter().find(|&v| {v.0 == k}).ok_or(Error::EnumMapKeyNotFound(k))?;
        Ok(val.1.clone())
    }

    pub fn is_enum(&self) -> bool {
        self.enum_map.is_some()
    }

    pub fn is_subtag_used(&self) -> bool {
        self.subtags_map.is_some()
    }

    pub fn subtag_name(&self, subtag: u8) -> Option<String> {
        if let Some(map) = &self.subtags_map {
            for (k, v) in map {
                if *k == subtag {
                    return Some(v.clone());
                }
            }
            None
        } else {
            None
        }
    }

    pub fn subtags_map<'a>(&'a self) -> &'a Option<Vec<(u8, String)>> {&self.subtags_map}

    pub fn tag(&self) -> u8 {self.tag}

    pub fn is_in_range(&self, val: i64) -> bool {
        val >= self.range.start && val <= self.range.end
    }

    pub fn use_subtag<'a>(mut self, subtags_map: &[(u8, &'a str)]) -> Self {
        let mut map_cloned = Vec::with_capacity(subtags_map.len());
        for (k, v) in subtags_map {
            map_cloned.push((*k, v.to_string()));
        }
        self.subtags_map = Some(map_cloned);
        self
    }

    pub fn exact(mut self) -> Self {
        self.exact = true;
        self
    }

    pub fn non_empty(mut self) -> Self {
        self.non_empty = true;
        self
    }

    pub fn max_size(mut self, max_size: u8) -> Self {
        self.max_size = max_size;
        self
    }

    pub fn range(mut self, range: Range<i64>) -> Result<Self, Error> {
        let type_range = _get_default_range_by_repr_type(self.repr_type);
        if range.start < type_range.start || range.end > type_range.end {
            return Err(Error::InvalidRange { range: range, type_range: type_range });
        }
        self.range = range;
        Ok(self)
    }

    pub fn as_enum<'a>(mut self, enums: &[(i32, &'a str)]) -> Result<Self, Error> {
        if !self.repr_type.is_num() {
            return Err(Error::EnumRepresentationAllowedOnlyForNumbers);
        }
        let mut map_cloned = Vec::with_capacity(enums.len());
        for (k, v) in enums {
            if !self.is_in_range(*k as i64) {
                return Err(Error::EnumMapKeyOutOfRange { key: *k, range: self.range });
            }
            map_cloned.push((*k, v.to_string()));
        }
        self.enum_map = Some(map_cloned);
        Ok(self)
    }

    pub fn display(mut self, display_override_fn: fn(&TlvReprValue) -> String) -> Self {
        self.display_override_fn = Some(display_override_fn);
        self
    }

    pub fn parse(mut self, usage: Option<(&str, &str)>, parse_override_fn: fn(Option<u8>, &str) -> Result<Vec<u8>, String>) -> Self {
        self.parse_override_fn = Some(parse_override_fn);
        self.usage_override = match usage {
            Some(v) => Some((v.0.to_string(), v.1.to_string())),
            None => None,
        };
        self
    }

    fn _get_cli_name(&self) -> String {
        _to_cli_str(&self.name)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, EnumAsInner, Serialize, Deserialize)]
pub enum TlvReprValue {
    I8(i8),
    U8(u8),
    I16(i16),
    U16(u16),
    I32(i32),
    U32(u32),
    Data(Vec<u8>),
    String(String),
    Bool(bool),
    Enum {
        value: Box<Self>,
        name: String,
    }
}

impl TlvReprValue {
    pub fn from_tlv_and_descriptor(tlv: &Tlv, descriptor: &Descriptor) -> Result<Self, Error> {
        if descriptor.is_enum() && descriptor.repr_type.is_num() {
            let num = _get_tlv_num_value_any(tlv, descriptor)?;
            Ok(Self::Enum {
                value: Box::new(Self::_from_tlv_and_descriptor(tlv, descriptor)?),
                name: descriptor.get_enum_name(num)?,
            })
        } else {
            Self::_from_tlv_and_descriptor(tlv, descriptor)
        }
    }

    fn _from_tlv_and_descriptor(tlv: &Tlv, descriptor: &Descriptor) -> Result<Self, Error> {
        Ok(match descriptor.repr_type {
            ReprType::I8 => Self::I8(_get_tlv_num_value::<i8, 1>(tlv, descriptor)?),
            ReprType::U8 => Self::U8(_get_tlv_num_value::<u8, 1>(tlv, descriptor)?),
            ReprType::I16 => Self::I16(_get_tlv_num_value::<i16, 2>(tlv, descriptor)?),
            ReprType::U16 => Self::U16(_get_tlv_num_value::<u16, 2>(tlv, descriptor)?),
            ReprType::I32 => Self::I32(_get_tlv_num_value::<i32, 4>(tlv, descriptor)?),
            ReprType::U32 => Self::U32(_get_tlv_num_value::<u32, 4>(tlv, descriptor)?),
            ReprType::Data => Self::Data(_get_tlv_data_value(tlv, descriptor)?),
            ReprType::String => Self::String(_get_tlv_string_value(tlv, descriptor)?),
            ReprType::Bool => Self::Bool(_get_tlv_bool_value(tlv, descriptor)?),
        })
    }

    pub fn to_string_pretty(&self, verbose: bool) -> String {
        match self {
            Self::Data(data) => {
                let mut buf: String = if verbose {
                    format!("Data({})[", data.len())
                } else {
                    format!("[")
                };
                for i in 0..data.len() {
                    if i == data.len()-1 {
                        buf += &format!("{:02X}", data[i]);
                    } else {
                        buf += &format!("{:02X} ", data[i]);
                    }
                }
                buf += "]";
                buf
            },
            Self::Enum { value, name } => if verbose {
                format!("{name}({value:?})")
            } else {
                format!("{name}")
            }
            other => if verbose {
                format!("{other:?}")
            } else {
                match other {
                    Self::Bool(v) => format!("{v}"),
                    Self::I8(v) => format!("{v}"),
                    Self::U8(v) => format!("{v}"),
                    Self::I16(v) => format!("{v}"),
                    Self::U16(v) => format!("{v}"),
                    Self::I32(v) => format!("{v}"),
                    Self::U32(v) => format!("{v}"),
                    Self::String(v) => v.clone(),
                    _ => unreachable!()
                }
            }
        }
    }
}

#[derive(Clone)]
pub struct TlvRepr {
    tlv: Tlv,
    descriptor: Descriptor,
    value: TlvReprValue,
    subtag: Option<(u8, String)>,
}

impl Debug for TlvRepr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let subtag_str = if let Some(subtag) = &self.subtag {
            format!(".{}({})", subtag.1, subtag.0)
        } else {
            String::new()
        };
        let value_str = if let Some(display_fn) = self.descriptor.display_override_fn {
            (display_fn)(&self.value)
        } else {
            self.value.to_string_pretty(true)
        };
        f.write_str(&format!("{}({}){}: {}",
            self.descriptor.name, self.descriptor.tag, subtag_str, value_str))
    }
}

impl TlvRepr {
    pub fn from_tlv(tlv: Tlv, descriptors: &[Descriptor]) -> Result<Self, Error> {
        let descriptor = find_descriptor_by_tag(tlv.tag().into(), descriptors)?;
        let subtag = check_tlv(&tlv, &descriptor)?;
        let value = TlvReprValue::from_tlv_and_descriptor(&tlv, &descriptor)?;
        Ok(Self {
            tlv: tlv,
            descriptor: descriptor,
            value: value,
            subtag: subtag
        })
    }

    /// Input format - `param_name=<value>`
    /// <value> format depend of descriptor of this tag.
    /// Params with U8, U16, U32 types has a dec format, Data type has a hex format.
    /// subtag separated with colon(`:`) without spaces- `param_name=<subtag(u8)>:<the value itself>`.
    /// Examples:
    /// * **U8** - `param_name=123`
    /// * **U32** - `param_name=123456789`
    /// * **Data** - `param_name=01 02 03 4 5 A0 FF`
    /// * **String** - `param_name=string with spaces`
    /// * **U8 with subtag** - `param_name=1:123`
    /// * **Data with subtag** - `param_name=255:00 A0 FF`
    /// * **String with subtag** - `param_name=2:string_without_spaces`
    pub fn from_cli_str(str: &str, descriptors: &[Descriptor]) -> Result<Self, Error> {
        let sep_index = str.find('=').ok_or(Error::InvalidParamFormat(str.to_string()))?;
        let name = &str[..sep_index];
        let value_full = &str[sep_index+1..];
        let descriptor = find_descriptor_by_name(name, descriptors)?;
        let (subtag, value_str) = _parse_subtag_value(value_full, &descriptor)?;

        let tlv = if let Some(parse_fn) = descriptor.parse_override_fn {
            let raw = match (parse_fn)(subtag, value_str) {
                Ok(v) => v,
                Err(e) => return Err(Error::InvalidParamFormat(e)),
            };
            _create_tlv_from_raw(descriptor.tag, &raw, subtag)?
        } else {
            match descriptor.repr_type {
                ReprType::I8 => _create_tlv_from_num_value::<i8>(descriptor.tag, value_str, subtag, &descriptor.enum_map)?,
                ReprType::U8 => _create_tlv_from_num_value::<u8>(descriptor.tag, value_str, subtag, &descriptor.enum_map)?,
                ReprType::I16 => _create_tlv_from_num_value::<i16>(descriptor.tag, value_str, subtag, &descriptor.enum_map)?,
                ReprType::U16 => _create_tlv_from_num_value::<u16>(descriptor.tag, value_str, subtag, &descriptor.enum_map)?,
                ReprType::I32 => _create_tlv_from_num_value::<i32>(descriptor.tag, value_str, subtag, &descriptor.enum_map)?,
                ReprType::U32 => _create_tlv_from_num_value::<u32>(descriptor.tag, value_str, subtag, &descriptor.enum_map)?,
                ReprType::Data => _create_tlv_from_data_value(descriptor.tag, value_str, subtag)?,
                ReprType::String => _create_tlv_from_string_value(descriptor.tag, value_str, subtag)?,
                ReprType::Bool => _create_tlv_from_bool_value(descriptor.tag, value_str, subtag)?,
            }
        };

        let subtag = check_tlv(&tlv, &descriptor)?;

        let value = TlvReprValue::from_tlv_and_descriptor(&tlv, &descriptor)?;

        Ok(Self {
            tlv: tlv,
            descriptor: descriptor,
            value: value,
            subtag: subtag,
        })
    }

    pub fn value<'a>(&'a self) -> &'a TlvReprValue {&self.value}

    pub fn tlv<'a>(&'a self) -> &'a Tlv {&self.tlv}

    pub fn descriptor<'a>(&'a self) -> &'a Descriptor {&self.descriptor}

    pub fn subtag<'a>(&'a self) -> &'a Option<(u8, String)> {&self.subtag}

    pub fn subtag_u8(&self) -> Option<u8> {self.subtag.as_ref().map(|v| v.0)}

    pub fn tag(&self) -> u8 {self.descriptor.tag}

    pub fn name<'a>(&'a self) -> &'a str {&self.descriptor.name}

    pub fn to_string_brief(&self) -> String {
        let subtag_str = if let Some(subtag) = &self.subtag {
            format!(".{}", subtag.1)
        } else {
            String::new()
        };
        let value_str = if let Some(display_fn) = self.descriptor.display_override_fn {
            (display_fn)(&self.value)
        } else {
            self.value.to_string_pretty(false)
        };
        format!("{}{}: {}", self.descriptor.name, subtag_str, value_str)
    }

    pub fn is_subtag(&self, subtag: u8) -> bool {
        if let Some(self_subtag) = &self.subtag {
            self_subtag.0 == subtag
        } else {
            false
        }
    }

    pub fn is_tag(&self, tag: u8) -> bool {
        self.descriptor.tag == tag
    }

    // pub fn as_i8(&self) -> Result<i8, Error> {
    //     self.value.clone().into_i8().or(Err(Error::DowncastTypeError {
    //         try_to: "i8".to_string(),
    //         try_from: self.descriptor.get_type_as_string()
    //     }))
    // }

    // pub fn as_u8(&self) -> Result<u8, Error> {
    //     self.value.clone().into_u8().or(Err(Error::DowncastTypeError {
    //         try_to: "u8".to_string(),
    //         try_from: self.descriptor.get_type_as_string()
    //     }))
    // }

    // pub fn as_i16(&self) -> Result<i16, Error> {
    //     self.value.clone().into_i16().or(Err(Error::DowncastTypeError {
    //         try_to: "i16".to_string(),
    //         try_from: self.descriptor.get_type_as_string()
    //     }))
    // }

    // pub fn as_u16(&self) -> Result<u16, Error> {
    //     self.value.clone().into_u16().or(Err(Error::DowncastTypeError {
    //         try_to: "u16".to_string(),
    //         try_from: self.descriptor.get_type_as_string()
    //     }))
    // }

    // pub fn as_i32(&self) -> Result<i32, Error> {
    //     self.value.clone().into_i32().or(Err(Error::DowncastTypeError {
    //         try_to: "i32".to_string(),
    //         try_from: self.descriptor.get_type_as_string()
    //     }))
    // }

    // pub fn as_u32(&self) -> Result<u32, Error> {
    //     self.value.clone().into_u32().or(Err(Error::DowncastTypeError {
    //         try_to: "u32".to_string(),
    //         try_from: self.descriptor.get_type_as_string()
    //     }))
    // }

    // pub fn as_bool(&self) -> Result<bool, Error> {
    //     self.value.clone().into_bool().or(Err(Error::DowncastTypeError {
    //         try_to: "bool".to_string(),
    //         try_from: self.descriptor.get_type_as_string()
    //     }))
    // }

    // pub fn as_data(&self) -> Result<Vec<u8>, Error> {
    //     self.value.clone().into_data().or(Err(Error::DowncastTypeError {
    //         try_to: "data".to_string(),
    //         try_from: self.descriptor.get_type_as_string()
    //     }))
    // }

    // pub fn as_string(&self) -> Result<String, Error> {
    //     self.value.clone().into_string().or(Err(Error::DowncastTypeError {
    //         try_to: "string".to_string(),
    //         try_from: self.descriptor.get_type_as_string()
    //     }))
    // }

    // pub fn as_enum(&self) -> Result<(Box<TlvReprValue>, String), Error> {
    //     self.value.clone().into_enum().or(Err(Error::DowncastTypeError {
    //         try_to: "enum".to_string(),
    //         try_from: self.descriptor.get_type_as_string()
    //     }))
    // }
}

/// Return data_size
fn _check_tlv_subtag(tlv: &Tlv, descriptor: &Descriptor) -> Result<usize, Error> {
    let raw_size = tlv.value().len();

    if let Some(subtags_map) = &descriptor.subtags_map {
        if raw_size == 0 {
            return Err(Error::ValueInvalid("Subtag used, but raw size of tlv value is null.".to_string()));
        }
        let subtag = tlv.value()[0];
        if !subtags_map.iter().any(|v| {v.0 == subtag}) {
            return Err(Error::InvalidSubtag {
                subtag: subtag, tag: descriptor.tag, tag_name: descriptor.name.clone() });
        }
        Ok(raw_size - 1)
    } else {
        Ok(raw_size)
    }
}

fn _get_tlv_data_value(tlv: &Tlv, descriptor: &Descriptor) -> Result<Vec<u8>, Error> {
    let data_size = _check_tlv_subtag(tlv, descriptor)?;
    if data_size > 0 {
        let data = if descriptor.is_subtag_used() {
            &tlv.value()[1..]
        } else {
            tlv.value()
        };
        Ok(data.to_vec())
    } else {
        Ok(Vec::new())
    }
}

fn _get_tlv_string_value(tlv: &Tlv, descriptor: &Descriptor) -> Result<String, Error> {
    let data = _get_tlv_data_value(tlv, descriptor)?;
    Ok(String::from_utf8_lossy(&data).to_string())
}

fn _get_tlv_bool_value(tlv: &Tlv, descriptor: &Descriptor) -> Result<bool, Error> {
    let val = _get_tlv_num_value::<u8, 1>(tlv, descriptor)?;
    Ok(val > 0)
}

fn _check_tlv_num_size<T>(tlv: &Tlv, descriptor: &Descriptor) -> Result<(), Error>
    where T: Sized,
{
    let data_size = _check_tlv_subtag(tlv, descriptor)?;

    if size_of::<T>() != data_size {
        return Err(Error::ValueInvalid(format!("Invalid data size of tlv value: must be {}, but given {}{}.",
            size_of::<T>(), data_size, if descriptor.is_subtag_used() {" (subtag used)"} else {""})));
    }

    Ok(())
}

fn _get_tlv_num_value<T, const S: usize>(tlv: &Tlv, descriptor: &Descriptor) -> Result<T, Error>
    where T: FromBytes<S>,
{
    _check_tlv_num_size::<T>(tlv, descriptor)?;
    let data = if descriptor.is_subtag_used() {
        &tlv.value()[1..]
    } else {
        tlv.value()
    };

    let t = T::from_be_bytes(data.try_into().unwrap());
    
    Ok(t)
}

fn _get_tlv_num_value_any(tlv: &Tlv, descriptor: &Descriptor) -> Result<i32, Error> {
    let data_size = _check_tlv_subtag(tlv, descriptor)?;
    let data = if descriptor.is_subtag_used() {
        &tlv.value()[1..]
    } else {
        tlv.value()
    };

    let v: i32 = if descriptor.repr_type.is_signed() {
        if data_size == size_of::<i8>() {
            i8::from_be_bytes(data.try_into().unwrap()) as i32
        } else if data_size == size_of::<i16>() {
            i16::from_be_bytes(data.try_into().unwrap()) as i32
        } else if data_size == size_of::<i32>() {
            i32::from_be_bytes(data.try_into().unwrap())
        } else {
            let tag: u8 = tlv.tag().into();
            return Err(Error::ValueInvalid(format!("Tlv({tag}) has non num data size({}).", data_size)));
        }
    } else {
        if data_size == size_of::<u8>() {
            u8::from_be_bytes(data.try_into().unwrap()) as i32
        } else if data_size == size_of::<u16>() {
            u16::from_be_bytes(data.try_into().unwrap()) as i32
        } else if data_size == size_of::<u32>() {
            u32::from_be_bytes(data.try_into().unwrap()) as i32
        } else {
            let tag: u8 = tlv.tag().into();
            return Err(Error::ValueInvalid(format!("Tlv({tag}) has non num data size({}).", data_size)));
        }
    };
    
    Ok(v)
}

fn _check_tlv_num<T, const S: usize>(tlv: &Tlv, descriptor: &Descriptor) -> Result<(), Error>
    where T: PrimInt + FromBytes<S>,
{
    _check_tlv_num_size::<T>(tlv, descriptor)?;
    let num = _get_tlv_num_value::<T, S>(tlv, descriptor)?;
    let i64_repr: i64 = num.to_i64().unwrap();
    if !descriptor.is_in_range(i64_repr) {
        return Err(Error::ValueInvalid(format!(
            "Value of tag {}({}) invalid: must be in range {:?}, but given {i64_repr}.",
            descriptor.name, descriptor.tag, descriptor.range)));
    }
    if let Some(enum_map) = &descriptor.enum_map {
        let mut is_enum = false;
        for (k, _) in enum_map {
            if *k as i64 == i64_repr {
                is_enum = true;
                break;
            }
        }
        if !is_enum {
            return Err(Error::ValueInvalid(format!("Value of tag {}({}) invalid: {i64_repr} not in enum: {:?}",
                descriptor.name, descriptor.tag, enum_map)));
        }
    }

    Ok(())
}

fn _check_tlv_data(tlv: &Tlv, descriptor: &Descriptor) -> Result<(), Error> {
    let data_size = _check_tlv_subtag(tlv, descriptor)?;
    if data_size == 0 && descriptor.non_empty {
        return Err(Error::ValueInvalid(format!("Value of tag {}({}) invalid: must be non empty.",
            descriptor.name, descriptor.tag)));
    }
    if data_size > descriptor.max_size as usize {
        return Err(Error::ValueInvalid(format!(
            "Value of tag {}({}) invalid: too big size({data_size}), max allowed {}.",
            descriptor.name, descriptor.tag, descriptor.max_size)));
    }
    if descriptor.exact && data_size != descriptor.max_size as usize {
        return Err(Error::ValueInvalid(format!(
            "Value of tag {}({}) invalid: incorrect size({data_size}), must be {}.",
            descriptor.name, descriptor.tag, descriptor.max_size)));
    }
    Ok(())
}

fn _check_tlv_string(tlv: &Tlv, descriptor: &Descriptor) -> Result<(), Error> {
    _check_tlv_data(tlv, descriptor)
}

fn _check_tlv_bool(tlv: &Tlv, descriptor: &Descriptor) -> Result<(), Error> {
    _check_tlv_num::<u8, 1>(tlv, descriptor)
}

/// Return subtag
pub fn check_tlv(tlv: &Tlv, descriptor: &Descriptor) -> Result<Option<(u8, String)>, Error> {
    match descriptor.repr_type {
        ReprType::I8 => _check_tlv_num::<i8, 1>(tlv, descriptor)?,
        ReprType::U8 => _check_tlv_num::<u8, 1>(tlv, descriptor)?,
        ReprType::I16 => _check_tlv_num::<i16, 2>(tlv, descriptor)?,
        ReprType::U16 => _check_tlv_num::<u16, 2>(tlv, descriptor)?,
        ReprType::I32 => _check_tlv_num::<i32, 4>(tlv, descriptor)?,
        ReprType::U32 => _check_tlv_num::<u32, 4>(tlv, descriptor)?,
        ReprType::Data => _check_tlv_data(tlv, descriptor)?,
        ReprType::String => _check_tlv_string(tlv, descriptor)?,
        ReprType::Bool => _check_tlv_bool(tlv, descriptor)?,
    }
    if descriptor.is_subtag_used() {
        let subtag_code = tlv.value()[0];
        let subtag_name = descriptor.subtag_name(subtag_code).ok_or(Error::InvalidSubtag {
            subtag: tlv.value()[0], tag: descriptor.tag, tag_name: descriptor.name.clone() })?;
        Ok(Some((subtag_code, subtag_name)))
    } else {
        Ok(None)
    }
}

pub fn find_descriptor_by_tag(tag: u8, descriptors: &[Descriptor]) -> Result<Descriptor, Error> {
    let x = descriptors.iter()
        .find(|&x| x.tag == tag)
        .cloned()
        .ok_or(Error::DescriptorNotFound(tag.to_string()));
    x
}

pub fn find_descriptor_by_name(name: &str, descriptors: &[Descriptor]) -> Result<Descriptor, Error> {
    let name_cli = _to_cli_str(name);
    let x = descriptors.iter()
        .find(|&x| x._get_cli_name() == name_cli)
        .cloned()
        .ok_or(Error::DescriptorNotFound(name.to_string()));
    x
}

pub fn from_tlv_buffer_lossy(tlv_buf: &[u8], descriptors: &[Descriptor]) -> Vec<TlvRepr> {
    let mut result = Vec::new();
    let tlvs: Vec<Tlv> = Tlv::parse_all(tlv_buf);
    for tlv in tlvs {
        let tlv_str = format!("{tlv:?}");
        match TlvRepr::from_tlv(tlv, descriptors) {
            Ok(v) => result.push(v),
            Err(e) => log::debug!("Fail to create TlvRepr from {tlv_str}: {e:?}."),
        }
    }
    result
}

pub fn from_tlv_buffer(tlv_buf: &[u8], descriptors: &[Descriptor]) -> Result<Vec<TlvRepr>, Error> {
    let mut result = Vec::new();
    let tlvs: Vec<Tlv> = Tlv::parse_all(tlv_buf);
    for tlv in tlvs {
        result.push(TlvRepr::from_tlv(tlv, descriptors)?);
    }
    Ok(result)
}

pub fn to_tlv_buffer(tlv_repr: &Vec<TlvRepr>) -> Vec<u8> {
    let mut buf = Vec::new();
    for t in tlv_repr {
        buf.extend(t.tlv().to_vec());
    }
    buf
}

fn _create_tlv_from_raw(tag: u8, raw: &[u8], subtag: Option<u8>) -> Result<Tlv, Error> {
    let mut data = raw.to_vec();
    if let Some(subtag) = subtag {
        data.insert(0, subtag);
    }
    let tlv = Tlv::new(Tag::try_from_u8(tag)?, data)?;
    Ok(tlv)
}

fn _create_tlv_from_num_value<T>(tag: u8, str: &str, subtag: Option<u8>, enum_map: &Option<Vec<(i32, String)>>)
    -> Result<Tlv, Error>
where
    T: PrimInt + FromStr + ToBytes,
    <T as FromStr>::Err: Debug, 
{
    let mut try_from_enum: Option<T> = None;
    if let Some(enum_map) = enum_map {
        let str_cli = _to_cli_str(str);
        for (k, v) in enum_map {
            if _to_cli_str(v) == str_cli {
                try_from_enum = Some(T::from(*k).unwrap());
                break;
            }
        }
    }

    let value: T = match try_from_enum {
        Some(v) => v,
        None => match T::from_str(str) {
            Ok(v) => v,
            Err(e) => return Err(Error::ParseError(format!("Fail to parse '{str}': {e:?}"))),
        },
    };
    
    let mut data = value.to_be_bytes().as_ref().to_vec();
    if let Some(subtag) = subtag {
        data.insert(0, subtag);
    }
    let tlv = Tlv::new(Tag::try_from_u8(tag)?, data)?;
    Ok(tlv)
}

fn _create_tlv_from_data_value(tag: u8, str: &str, subtag: Option<u8>) -> Result<Tlv, Error> {
    let bytes_str: Vec<&str> = str.split(' ').collect();
    let mut data = Vec::new();
    if let Some(subtag) = subtag {
        data.push(subtag);
    }
    for byte_str in bytes_str {
        if byte_str.is_empty() {
            continue;
        }
        let byte = match u8::from_str_radix(byte_str, 16) {
            Ok(v) => v,
            Err(e) => return Err(Error::ParseError(format!("Fail to parse '{byte_str}': {e:?}"))),
        };
        data.push(byte);
    }
    let tlv = Tlv::new(Tag::try_from_u8(tag)?, data)?;
    Ok(tlv)
}

fn _create_tlv_from_string_value(tag: u8, str: &str, subtag: Option<u8>) -> Result<Tlv, Error> {
    let mut data = str.as_bytes().to_vec();
    if let Some(subtag) = subtag {
        data.insert(0, subtag);
    }
    let tlv = Tlv::new(Tag::try_from_u8(tag)?, data)?;
    Ok(tlv)
}

fn _create_tlv_from_bool_value(tag: u8, str: &str, subtag: Option<u8>) -> Result<Tlv, Error> {
    let mut data = Vec::new();
    if let Some(subtag) = subtag {
        data.push(subtag);
    }
    if str == "1" || str == "true" {
        data.push(1);
    } else if str == "0" || str == "false" {
        data.push(0);
    } else {
        return Err(Error::InvalidParamFormat(format!(
            "Param '{str}' is incorrect: expected a boolean value(1/true/0/false).")));
    }
    let tlv = Tlv::new(Tag::try_from_u8(tag)?, data)?;
    Ok(tlv)
}

fn _parse_subtag_value<'a>(str: &'a str, descriptor: &Descriptor) -> Result<(Option<u8>, &'a str), Error> {
    if let Some(subtags_map) = &descriptor.subtags_map {
        let sep_index = str.find(':').ok_or(Error::ParseError(format!("Fail to parse '{str}': subtag must be set.")))?;
        let subtag_str = &str[..sep_index];
        let subtag_str_cli = _to_cli_str(subtag_str);
        let value_str = &str[sep_index+1..];
        let mut subtag_from_name: Option<u8> = None;
        for s in subtags_map {
            if subtag_str_cli == _to_cli_str(&s.1) {
                subtag_from_name = Some(s.0);
                break;
            }
        }
        let subtag: u8 = if let Some(subtag_from_name) = subtag_from_name {
            subtag_from_name
        } else {
            subtag_str_cli.parse().or(Err(Error::ParseError(format!(
                "Fail to parse subtag from '{subtag_str}': \
                Value did not match any string value and parse as num was failed."))))?
        };
        Ok((Some(subtag), value_str))
    } else {
        Ok((None, &str))
    }
}

fn _to_cli_str(str: &str) -> String {
    str.to_lowercase()
    .replace(' ', "-")
    .replace('_', "-")
    .replace(',', "")
}

fn _format_iter<'a, T, D>(data: T, sep: &str) -> String
where
    D: 'a + Display,
    T: Iterator<Item = &'a D>,
{
    let mut buf = String::new();
    let mut is_first = true;
    for d in data {
        let sep_current = if is_first {
            ""
        } else {
            sep
        };
        buf.push_str(&format!("{sep_current}{d}"));
        is_first = false;
    }
    buf
}

fn _format_map<K, V>(map: &Vec<(K, V)>, sep: &str) -> String
where
    K: Display,
    V: Display,
{
    let mut buf = String::new();
    let mut is_first = true;
    for (k, v) in map {
        let sep_current = if is_first {
            ""
        } else {
            sep
        };
        buf.push_str(&format!("{sep_current}{v}({k})"));
        is_first = false;
    }
    buf
}

#[cfg(test)]
mod tests {
    use super::*;

    fn descriptors() -> Vec<Descriptor> {
        let subtags = vec![(0, "SUBTAG0"), (1, "SUBTAG1"), (255, "SUBTAG255")];

        let enum_map = vec![(0, "ENUM0"), (1, "ENUM1"), (255, "ENUM255")];

        let mut descriptors = Vec::new();
        descriptors.push(Descriptor::new("param_i8", 1, ReprType::I8));
        descriptors.push(Descriptor::new("param_u8", 2, ReprType::U8));
        descriptors.push(Descriptor::new("param_u16", 3, ReprType::U16).range(1..1000).unwrap());
        descriptors.push(Descriptor::new("param_i32", 4, ReprType::I32).range(-1000..0).unwrap());
        descriptors.push(Descriptor::new("param_u32", 4, ReprType::U32));
        descriptors.push(Descriptor::new("param_data", 5, ReprType::Data).max_size(10));
        descriptors.push(Descriptor::new("param_data_exact", 6, ReprType::Data).max_size(10).exact());
        descriptors.push(Descriptor::new("param_string", 7, ReprType::String).max_size(20));
        descriptors.push(Descriptor::new("param_string_exact", 8, ReprType::String).max_size(10).exact());
        descriptors.push(Descriptor::new("param_string_nonempty", 9, ReprType::String).max_size(10).non_empty());
        descriptors.push(Descriptor::new("param_i8_s", 10, ReprType::I8).use_subtag(&subtags));
        descriptors.push(Descriptor::new("param_string_s", 11, ReprType::String).use_subtag(&subtags));
        descriptors.push(Descriptor::new("param_u8_enum", 12, ReprType::U8).as_enum(&enum_map).unwrap());
        descriptors.push(Descriptor::new("param_u8_enum_s", 12, ReprType::U8)
            .use_subtag(&subtags).as_enum(&enum_map).unwrap());
        descriptors.push(Descriptor::new("Free Human param name", 13, ReprType::String));
        descriptors.push(Descriptor::new("param_override", 20, ReprType::Data).max_size(8).exact()
            .display(|v| {
                if let TlvReprValue::Data(data) = v {
                    let mut buf = String::new();
                    for i in 0..4 {
                        let c = u16::from_be_bytes(data[i*2..i*2+2].try_into().unwrap());
                        buf.push_str(&format!("{c:04X}"));
                        if i != 3 {
                            buf.push(' ');
                        }
                    }
                    buf
                } else {
                    String::new()
                }
            })
            .parse(Some(("R G B W", "All colors as U16 hex - FFFF")), |_, value_str| {
                let tokens: Vec<&str> = value_str.split(' ').collect();
                if tokens.len() != 4 {
                    return Err(format!("Color must have format 'FFFF FFFF FFFF FFFF' but given: '{value_str}'"));
                }
                let mut data = Vec::with_capacity(8);
                for t in tokens {
                    match u16::from_str_radix(t, 16) {
                        Ok(v) => data.extend_from_slice(&v.to_be_bytes()),
                        Err(e) => return Err(format!("Fail to parse '{t}': {e:?}.")),
                    }
                }
                Ok(data)
            }));

        descriptors
    }

    const CLI_INPUT: [&str;24] = [
        "param_i8=-127",
        "param_u8=255",
        "param_u16=1000",
        "param_u16=1",
        "param_i32=-1000",
        "param_i32=0",
        "param_u32=4294967295",
        "param_data=0 1 02 0A",
        "param_data=",
        "param_data=0 1 2 3 4 5 6 7 8 9",
        "param_data_exact=0 1 2 3 4 5 6 7 8 9",
        "param_string=simple string",
        "param_string=",
        "param_string_exact=0123456789",
        "param_string_nonempty=0",
        "param_i8_s=0:-123",
        "param_string_s=SUBTAG255:simple string",
        "param_u8_enum=ENUM0",
        "param_u8_enum=255",
        "param_u8_enum_s=0:ENUM1",
        "param_u8_enum_s=1:ENUM255",
        "param_override=0011 2233 4455 6677",
        "free_human_param_name=Some string",
        "free-human-param-name=",
    ];

    #[test]
    fn parse_cli_str() -> Result<(), Error> {
        let descriptors = descriptors();

        for str in CLI_INPUT {
            let tlv_repr = TlvRepr::from_cli_str(str, &descriptors)?;
            println!("'{str}' => {:?} => {}", tlv_repr, tlv_repr.descriptor.get_usage());
        }

        Ok(())
    }
}
