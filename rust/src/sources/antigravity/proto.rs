use crate::Error;
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug)]
pub(super) struct Malformed;

impl From<Malformed> for Error {
    fn from(_: Malformed) -> Self {
        Self::InvalidArgument("malformed Antigravity protobuf".into())
    }
}

type Result<T> = std::result::Result<T, Malformed>;

#[derive(Clone, Copy)]
enum Field<'a> {
    Integer(u64),
    Bytes(&'a [u8]),
    Fixed,
}

pub(super) struct Message<'a> {
    fields: Vec<(u32, Field<'a>)>,
}

fn varint(bytes: &[u8]) -> Result<(u64, &[u8])> {
    let mut value = 0;
    for (index, byte) in bytes.iter().copied().take(10).enumerate() {
        if index == 9 && byte > 1 {
            break;
        }
        value |= u64::from(byte & 0x7f) << (index * 7);
        if byte & 0x80 == 0 {
            return Ok((value, &bytes[index + 1..]));
        }
    }
    Err(Malformed)
}

impl<'a> Message<'a> {
    pub(super) fn parse(bytes: &'a [u8]) -> Result<Self> {
        Self::selected(bytes, &[])
    }

    pub(super) fn selected(mut bytes: &'a [u8], wanted: &[u32]) -> Result<Self> {
        let mut fields = Vec::new();
        while !bytes.is_empty() {
            let (tag, rest) = varint(bytes)?;
            let number = u32::try_from(tag >> 3).map_err(|_| Malformed)?;
            if number == 0 || number >= 1 << 29 {
                return Err(Malformed);
            }
            let (field, remaining) = match tag & 7 {
                0 => {
                    let (value, rest) = varint(rest)?;
                    (Field::Integer(value), rest)
                }
                1 => (Field::Fixed, rest.get(8..).ok_or(Malformed)?),
                2 => {
                    let (length, rest) = varint(rest)?;
                    let length = usize::try_from(length).map_err(|_| Malformed)?;
                    let (value, rest) = rest.split_at_checked(length).ok_or(Malformed)?;
                    (Field::Bytes(value), rest)
                }
                5 => (Field::Fixed, rest.get(4..).ok_or(Malformed)?),
                _ => return Err(Malformed),
            };
            if wanted.is_empty() || wanted.contains(&number) {
                fields.push((number, field));
            }
            bytes = remaining;
        }
        Ok(Self { fields })
    }

    pub(super) fn integer(&self, number: u32) -> Result<Option<u64>> {
        let mut result = None;
        for (_, field) in self.fields.iter().filter(|(key, _)| *key == number) {
            let Field::Integer(value) = field else {
                return Err(Malformed);
            };
            result = Some(*value);
        }
        Ok(result)
    }

    fn bytes(&self, number: u32) -> impl DoubleEndedIterator<Item = Result<&'a [u8]>> + '_ {
        self.fields
            .iter()
            .filter(move |(key, _)| *key == number)
            .map(|(_, field)| match field {
                Field::Bytes(value) => Ok(*value),
                _ => Err(Malformed),
            })
    }

    pub(super) fn message(&self, number: u32) -> Result<Option<Self>> {
        let mut messages = self.messages(number)?.into_iter();
        let Some(mut message) = messages.next() else {
            return Ok(None);
        };
        for other in messages {
            message.fields.extend(other.fields);
        }
        Ok(Some(message))
    }

    pub(super) fn messages(&self, number: u32) -> Result<Vec<Self>> {
        self.bytes(number)
            .map(|bytes| Self::parse(bytes?))
            .collect()
    }

    pub(super) fn text(&self, number: u32) -> Result<Option<&'a str>> {
        Ok(self.texts(number)?.last().copied())
    }

    pub(super) fn texts(&self, number: u32) -> Result<Vec<&'a str>> {
        self.bytes(number)
            .map(|value| std::str::from_utf8(value?).map_err(|_| Malformed))
            .collect()
    }

    pub(super) fn field_numbers(&self) -> BTreeSet<u64> {
        self.fields
            .iter()
            .map(|(number, _)| u64::from(*number))
            .collect()
    }

    pub(super) const fn is_empty(&self) -> bool {
        self.fields.is_empty()
    }

    pub(super) fn has_other_fields(&self, allowed: &[u32]) -> bool {
        self.fields
            .iter()
            .any(|(number, _)| !allowed.contains(number))
    }
}
