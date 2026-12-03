//!
//! Websocket- and WebRTC-like communication: two peers play a game directly against each other.
//! The rules of the payload are very strict: a payload that doesn't parse is dropped and a move
//! which breaks the rules is refused by the other peer.
//!
//! Run: cargo run -p webrtc
//!

use std::{
    hash::{Hash, Hasher},
    net::{IpAddr, Ipv4Addr},
    sync::{Arc, Mutex},
    time::Duration,
};

use libnoders::{
    Address, Node, crypto, tls,
    wire::{Reader, Writer},
};

#[derive(Clone)]
struct Identity {
    /// 1 plays X and moves first, 2 plays O.
    player: u8,
    port: u16,
    public: [u8; 32],
    secret: Option<[u8; 32]>,
}

impl Identity {
    fn new(player: u8, port: u16, local: u8) -> Self {
        // Keys derived from the player so the demo needs no key files. Never do this for real.
        let secret = crypto::sha256(format!("webrtc-demo-{player}").as_bytes());
        Identity {
            player,
            port,
            public: crypto::x25519_public(&secret),
            secret: (player == local).then_some(secret),
        }
    }
}
impl PartialEq for Identity {
    fn eq(&self, other: &Self) -> bool {
        self.player == other.player
    }
}
impl Eq for Identity {}
impl Hash for Identity {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.player.hash(state);
    }
}
impl Address for Identity {
    fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u8(self.player).u16(self.port).raw(&self.public);
        w.finish()
    }
    fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let mut r = Reader::new(bytes);
        let (player, port, public) = (r.u8()?, r.u16()?, r.array32()?);
        (r.remaining() == 0 && (player == 1 || player == 2)).then_some(Identity {
            player,
            port,
            public,
            secret: None,
        })
    }
}
impl From<Identity> for (IpAddr, u16) {
    fn from(i: Identity) -> Self {
        (IpAddr::V4(Ipv4Addr::LOCALHOST), i.port)
    }
}
impl tls::KeysTrait for Identity {
    fn tls_public(&self) -> [u8; 32] {
        self.public
    }
    fn tls_secret(&self) -> Option<[u8; 32]> {
        self.secret
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Refusal {
    NotYourTurn,
    CellTaken,
    GameOver,
}

#[derive(Debug, PartialEq)]
enum Payload {
    /// Put a mark on cell 0..=8.
    Move(u8),
    Accepted,
    Refused(Refusal),
}

impl From<Payload> for Vec<u8> {
    fn from(p: Payload) -> Vec<u8> {
        let mut w = Writer::new();
        match p {
            Payload::Move(cell) => w.u8(0).u8(cell),
            Payload::Accepted => w.u8(1),
            Payload::Refused(r) => w.u8(2).u8(r as u8),
        };
        w.finish()
    }
}
/// Strict: unknown tags, cells outside the board and extra bytes are all errors.
impl TryFrom<Vec<u8>> for Payload {
    type Error = ();
    fn try_from(bytes: Vec<u8>) -> Result<Self, ()> {
        let mut r = Reader::new(&bytes);
        let payload = match r.u8().ok_or(())? {
            0 => match r.u8().ok_or(())? {
                cell @ 0..=8 => Payload::Move(cell),
                _ => return Err(()),
            },
            1 => Payload::Accepted,
            2 => Payload::Refused(match r.u8().ok_or(())? {
                0 => Refusal::NotYourTurn,
                1 => Refusal::CellTaken,
                2 => Refusal::GameOver,
                _ => return Err(()),
            }),
            _ => return Err(()),
        };
        if r.remaining() != 0 {
            return Err(());
        }
        Ok(payload)
    }
}

/// Each peer keeps its own copy of the board and checks every move of the other peer.
#[derive(Default)]
struct Game {
    board: [u8; 9],
    moves: u8,
}

impl Game {
    fn next_player(&self) -> u8 {
        if self.moves % 2 == 0 { 1 } else { 2 }
    }
    fn winner(&self) -> Option<u8> {
        const LINES: [[usize; 3]; 8] = [
            [0, 1, 2],
            [3, 4, 5],
            [6, 7, 8],
            [0, 3, 6],
            [1, 4, 7],
            [2, 5, 8],
            [0, 4, 8],
            [2, 4, 6],
        ];
        LINES
            .iter()
            .find(|l| self.board[l[0]] != 0 && l.iter().all(|&i| self.board[i] == self.board[l[0]]))
            .map(|l| self.board[l[0]])
    }
    fn over(&self) -> bool {
        self.winner().is_some() || self.moves == 9
    }
    fn apply(&mut self, player: u8, cell: u8) -> Result<(), Refusal> {
        if self.over() {
            Err(Refusal::GameOver)
        } else if player != self.next_player() {
            Err(Refusal::NotYourTurn)
        } else if self.board[cell as usize] != 0 {
            Err(Refusal::CellTaken)
        } else {
            self.board[cell as usize] = player;
            self.moves += 1;
            Ok(())
        }
    }
    fn show(&self) -> String {
        self.board
            .chunks(3)
            .map(|row| {
                row.iter()
                    .map(|c| [' ', 'X', 'O'][*c as usize])
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join("|")
    }
}

struct Player {
    me: u8,
    node: Node<Identity, Payload>,
    game: Arc<Mutex<Game>>,
}

impl Player {
    fn new(me: u8, port: u16) -> Self {
        let game = Arc::new(Mutex::new(Game::default()));
        let theirs = game.clone();
        let opponent = 3 - me;
        let node = Node::<Identity, Payload>::new_default(Identity::new(me, port, me))
            .request_timeout(Duration::from_millis(800))
            .on_request(move |from, payload| match payload {
                // The opponent's move is checked against our copy of the rules.
                Payload::Move(cell) if from.player == opponent => {
                    Some(match theirs.lock().unwrap().apply(from.player, cell) {
                        Ok(()) => Payload::Accepted,
                        Err(why) => Payload::Refused(why),
                    })
                }
                _ => None,
            });
        node.start().expect("start");
        Player { me, node, game }
    }

    /// Play on our board, then tell the opponent. If they refuse the move is taken back.
    fn play(&self, to: &Identity, cell: u8) -> Result<Payload, libnoders::NodeError> {
        let mut game = self.game.lock().unwrap();
        let before = (game.board, game.moves);
        if let Err(why) = game.apply(self.me, cell) {
            return Ok(Payload::Refused(why));
        }
        drop(game);
        let result = self
            .node
            .send(to, Payload::Move(cell))
            .map(|res| res.payload);
        if result != Ok(Payload::Accepted) {
            let mut game = self.game.lock().unwrap();
            (game.board, game.moves) = before;
        }
        result
    }
}

fn main() {
    let (x, o) = (Player::new(1, 36201), Player::new(2, 36202));
    let (to_o, to_x) = (Identity::new(2, 36202, 1), Identity::new(1, 36201, 2));

    // Both peers play in turn, always taking the first free cell of their own order.
    let (x_order, o_order) = ([4u8, 0, 2, 6, 5], [1u8, 3, 8, 7]);
    let (mut xi, mut oi) = (0, 0);
    while !x.game.lock().unwrap().over() {
        let turn = x.game.lock().unwrap().next_player();
        let (player, to, order, i) = if turn == 1 {
            (&x, &to_o, &x_order[..], &mut xi)
        } else {
            (&o, &to_x, &o_order[..], &mut oi)
        };
        let cell = order[*i];
        *i += 1;
        let res = player.play(to, cell);
        println!(
            "player {turn} plays cell {cell}: {res:?}   board {}",
            x.game.lock().unwrap().show()
        );
    }
    match x.game.lock().unwrap().winner() {
        Some(w) => println!("player {w} wins"),
        None => println!("draw"),
    }

    // Cheating attempts.
    println!(
        "\nplayer 2 tries to move after the game ended: {:?}",
        o.play(&to_x, 5)
    );
    println!(
        "player 1 plays out of the board (cell 9): {:?}",
        x.node.send(&to_o, Payload::Move(9)).map(|_| ())
    );
    println!(
        "(the payload didn't parse, so the other peer dropped the packet and nothing came back)"
    );
}
