//!
//! Mesh network communication.
//! Good encryption.
//! Has multiple physical mediums the packet can travel over.
//!

use std::net::IpAddr;

use libnoders::Config;

struct Port(u16);
struct Hertz(u32);
struct Meter(u32);
struct Radian(f64);

enum Medium {
    /// Ip Address, Port
    Internet(IpAddr, Port),
    /// Frequency, Bandwidth
    Radio(Hertz, Hertz),
    /// Distance, Theta, Azimuth
    Mirror(Meter, Radian, Radian),
}

/// Latitude, Longitude, Height
struct Location(f64, f64, f64);

/// Weather events
enum Weather {
    Clear,
    Cloudy,
    Raining,
    Snowing,
}

/// Peer identity type
enum Identity {
    Direct(Medium),
    Jump(Box<Identity>),
}

/// Peer packet payload
enum Payload {
    /// Peer hello
    Hello,
    /// Transfer packet traffic to different physical medium
    ReqTransferMedium,
    ResTransferMedium(Medium),
    /// Request time
    ReqTime,
    ResTime(u64),
    /// Request location
    ReqLocation,
    ResLocation(Location),
    /// Request weather
    ReqWeather,
    ResWeather(Weather),
}

fn main() {
    Config::<Identity, Payload>::new()
        .encrypt(|from: Identity, to: Identity, a: Vec<u8>| {
            let b: Vec<u8> = Vec::new();
            Ok(b)
        })
        .handle(|from: Identity, to: Identity, a: Vec<u8>| {
            let b: Vec<u8> = Vec::new();
            Ok(b)
        });
}
