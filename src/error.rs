use std::{num::ParseIntError, ops::Range};

use iso7816_tlv::TlvError;


#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("Descriptor for {0} not found.")]
    DescriptorNotFound(String),
    #[error("String param is invalid: {0}.")]
    InvalidParamFormat(String),
    #[error("Tlv parse or create error: {0}.")]
    TlvError(String),
    #[error("Parameter parse error: {0}.")]
    ParseError(String),
    #[error("Value is invalid: {0}.")]
    ValueInvalid(String),
    #[error("Descriptor does not have the enum map.")]
    DescriptorDoesNotHaveEnumMap,
    #[error("Enum map in descriptor not contain key {0}.")]
    EnumMapKeyNotFound(i32),
    #[error("Enum map key {key} not in a range {range:?}.")]
    EnumMapKeyOutOfRange {
        key: i32,
        range: Range<i64>
    },
    #[error("Enum representation allowed only for number types.")]
    EnumRepresentationAllowedOnlyForNumbers,
    #[error("Range({range:?}) out of type range({type_range:?}).")]
    InvalidRange {
        range: Range<i64>,
        type_range: Range<i64>,
    },
    #[error("Subtag {subtag} not supported for tag {tag_name}({tag})")]
    InvalidSubtag {
        subtag: u8,
        tag: u8,
        tag_name: String,
    },
    #[error("Downcast failed: try cast {try_from} to {try_to}, but it is impossible.")]
    DowncastTypeError {
        try_to: String,
        try_from: String,
    },
}

impl From<TlvError> for Error {
    fn from(value: TlvError) -> Self {
        Error::TlvError(value.to_string())
    }
}

impl From<ParseIntError> for Error {
    fn from(value: ParseIntError) -> Self {
        Error::ParseError(value.to_string())
    }
}
