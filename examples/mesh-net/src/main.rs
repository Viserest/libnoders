//!
//! Mesh network communication.
//! Good encryption.
//! Has multiple physical mediums the packet can travel over.
//!

use std::net::IpAddr;

use node::{Config, HandlerError, InternetTrait};

#[derive(Clone)]
enum Medium {
    /// Ip Address, Port
    Internet(IpAddr, u16),
    /// Frequency, Bandwidth
    Radio(u64, u64),
    /// Distance, Theta, Azimuth
    Mirror(u64, f64, f64),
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
#[derive(Clone)]
enum Identity {
    Direct(Medium),
    Jump(Box<Identity>),
}
impl InternetTrait for Identity {
    fn a(&self) -> Result<(IpAddr, u16), HandlerError> {
        // if connection method is through internet, then return it.
        let b = |medium: &Medium| match medium {
            Medium::Internet(ip, port) => Ok((ip.clone(), *port)),
            _ => Err(HandlerError::UnknownInternetAddress),
        };
        match self {
            // Connects directly.
            Identity::Direct(medium) => b(medium),
            // Connects through a jump. Doesn't allow recursive identity jumps.
            Identity::Jump(id) => match id.as_ref() {
                Identity::Direct(medium) => b(medium),
                Identity::Jump(_) => Err(HandlerError::DoubleJump),
            },
        }
    }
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
    let config = Config::new()
        .identity::<Identity>()
        .payload::<Payload>()
        .encrypt(|_from, _to, _packet| {
            let b: Vec<u8> = Vec::new();
            Ok(b)
        })
        .handler(|_from, _to, _packet| Ok(()));
}
