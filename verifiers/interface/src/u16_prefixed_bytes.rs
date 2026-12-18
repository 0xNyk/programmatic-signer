use {
    core::{marker::PhantomData, mem::MaybeUninit},
    wincode::{
        ReadResult, SchemaRead, SchemaWrite, WriteError, WriteResult,
        config::ConfigCore,
        io::{Reader, Writer},
    },
};

/// Borrowed bytes with a `u16` little-endian length prefix.
pub struct U16PrefixedBytes<'a>(PhantomData<&'a [u8]>);

// SAFETY: `size_of` returns exactly the number of bytes `write` writes, and `TYPE_META` is the
// default `Dynamic`.
unsafe impl<'a, C: ConfigCore> SchemaWrite<C> for U16PrefixedBytes<'a> {
    type Src = &'a [u8];

    #[inline]
    fn size_of(src: &Self::Src) -> WriteResult<usize> {
        src.len()
            .checked_add(size_of::<u16>())
            .ok_or(WriteError::Custom("byte length overflows usize"))
    }

    #[inline]
    fn write(mut writer: impl Writer, src: &Self::Src) -> WriteResult<()> {
        let len = u16::try_from(src.len())
            .map_err(|_| WriteError::Custom("byte length exceeds u16::MAX"))?;
        writer.write(&len.to_le_bytes())?;
        writer.write(src)?;
        Ok(())
    }
}

// SAFETY: `read` initializes `dst` on success, and `TYPE_META` is the default `Dynamic`.
unsafe impl<'de, C: ConfigCore> SchemaRead<'de, C> for U16PrefixedBytes<'de> {
    type Dst = &'de [u8];

    #[inline]
    fn read(mut reader: impl Reader<'de>, dst: &mut MaybeUninit<Self::Dst>) -> ReadResult<()> {
        let len = u16::from_le_bytes(reader.take_array()?);
        dst.write(reader.take_borrowed(usize::from(len))?);
        Ok(())
    }
}
