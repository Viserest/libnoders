pub struct Packet<I, P>
where
    I: Into<Vec<u8>>,
    P: Into<Vec<u8>>,
{
    from: I,
    to: I,
    payload: P,
    checksum: [u8; 32],
}
