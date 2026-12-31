fn xmxor(data: &[u8], key: &[u8]) -> Vec<u8> {
    let length = data.len();
    let mut encoded = vec![0u8; length];
    for (index, value) in data.iter().enumerate() {
        let at = (index * 4) & 28;
        let d0 = key[at] as u32;
        let d1 = key[at + 1] as u32;
        let value = *value as u32;
        let mut mixed = ((((value << 4) | (value >> 4)) & 0xff) + d0) & 0xff;
        mixed = (!mixed) ^ d1;
        let masked = mixed & 0xff;
        mixed = ((((masked << 3) | (masked >> 5)) & 0xff) + d1) & 0xff;
        mixed = (mixed ^ d0) & 0xff;
        encoded[length - index - 1] = (!mixed) as u8;
    }
    let last = encoded[length - 1] ^ encoded[length - 2];
    let first = encoded[0];
    encoded[0] = (!last).wrapping_add(first);
    encoded[1] = (encoded[0] ^ encoded[length - 1] ^ 0xfe).wrapping_add(encoded[1]);
    encoded[2] = encoded[2].wrapping_add(last.wrapping_sub(first) ^ encoded[1].rotate_left(3) ^ 2);
    for index in 0..length - 4 {
        let temp = encoded[index + 2].rotate_left(3) ^ encoded[index + 1] ^ (index as u8).wrapping_add(3);
        encoded[index + 3] = (!temp).wrapping_add(encoded[index + 3]);
    }
    encoded[length - 1] ^= encoded[length - 2];
    let total = encoded[1..].iter().fold(0u8, |sum, value| sum.wrapping_add(*value));
    encoded[0] = (encoded[0] ^ encoded[1]).wrapping_add(total);
    encoded
}
fn main() {
    let key: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(3));
    let data: Vec<u8> = (0..40u8).map(|i| i.wrapping_mul(11).wrapping_add(5)).collect();
    let out = xmxor(&data, &key);
    print!("key "); for b in key.iter() { print!("{:02x}", b); } println!();
    print!("data "); for b in data.iter() { print!("{:02x}", b); } println!();
    print!("out "); for b in out.iter() { print!("{:02x}", b); } println!();
}
