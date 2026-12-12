//! A relayer's wire format, and a client for it.
//!
//! A relayer submits private-mode spends from its own account (the service
//! is `kenter-relayer`, which a tunnler mounts at `/relayer`). Byte fields
//! are hex; amounts are decimal strings in the asset's smallest unit.

use serde::{Deserialize, Serialize};

use crate::ClientError;

/// What the relayer serves and what it charges, for the wallet to read.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Info {
    /// The network it submits to, by name.
    pub network: String,
    /// Its Stellar account: the `fee_to` of every spend it takes.
    pub account: String,
    /// The payment contracts it submits for.
    pub contracts: Vec<ServedContract>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServedContract {
    pub contract: String,
    /// The least `fee` it takes from a redemption, in the asset's smallest
    /// unit, as a decimal string.
    pub redeem_fee: String,
    /// The fee pool whose note pays for a `pay` here.
    pub fee_pool: String,
}

/// A spend's proof and the values it is bound to. Byte fields are hex.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Spend {
    pub contract: String,
    pub root: String,
    pub nullifier: String,
    pub proof: String,
}

/// `POST /redeem`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RedeemRequest {
    #[serde(flatten)]
    pub spend: Spend,
    pub recipient: String,
    /// Decimal string, in the asset's smallest unit.
    pub fee: String,
    pub fee_to: String,
}

/// `POST /pay`: the payment, and the redemption of the fee note that pays
/// for it. The fee note's `recipient` and `fee_to` are both the relayer and
/// its `fee` is the fee note's whole value.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PayRequest {
    #[serde(flatten)]
    pub spend: Spend,
    pub successor: String,
    pub fee_note: Spend,
}

/// What came of a request. `fee_tx` is set when a fee note was redeemed,
/// even if the payment after it then failed.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct Outcome {
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub fee_tx: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub tx: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub error: Option<String>,
}

/// Talks to one relayer.
#[derive(Debug, Clone)]
pub struct RelayerClient {
    http: reqwest::Client,
    url: String,
}

impl RelayerClient {
    /// `url` is the relayer's base, such as `http://127.0.0.1:8740`.
    pub fn new(url: &str) -> Self {
        Self { http: reqwest::Client::new(), url: url.trim_end_matches('/').to_string() }
    }

    pub fn url(&self) -> &str {
        &self.url
    }

    /// What it serves and charges.
    pub async fn info(&self) -> Result<Info, ClientError> {
        // The base itself: mounted at `/relayer`, the route has no slash after.
        let r = self.http.get(&self.url).send().await.map_err(net)?;
        r.json().await.map_err(net)
    }

    pub async fn redeem(&self, request: &RedeemRequest) -> Result<Outcome, ClientError> {
        self.post("redeem", request).await
    }

    pub async fn pay(&self, request: &PayRequest) -> Result<Outcome, ClientError> {
        self.post("pay", request).await
    }

    /// The outcome whatever the status: a refusal says why in its body.
    async fn post<T: Serialize>(&self, path: &str, body: &T) -> Result<Outcome, ClientError> {
        let r = self.http.post(format!("{}/{path}", self.url)).json(body).send().await.map_err(net)?;
        let status = r.status();
        match r.json::<Outcome>().await {
            Ok(out) => Ok(out),
            Err(e) => Err(ClientError::Relayer(format!("it answered {status} and nothing readable: {e}"))),
        }
    }
}

/// How long a relayed spend may still land after it was handed over. A
/// relayer keeps a proof any can submit while its root is accepted: the
/// current root, or one replaced less than a day ago (the contract's
/// `ROOT_LIFE`). Two days leaves a margin for slow ledgers.
pub const RELAYED_VALIDITY_SECONDS: u64 = 2 * 86_400;

/// A relayer that serves `contract` on this build's network: its client,
/// its account, and what it asks of a spend there.
pub async fn serving(url: &str, contract: &str) -> Result<(RelayerClient, String, ServedContract), String> {
    accept_url(url)?;
    let client = RelayerClient::new(url);
    let info = client.info().await.map_err(|e| format!("{url}: {e}"))?;
    let (account, served) = accept(url, &info, contract, crate::network::built())?;
    Ok((client, account, served))
}

/// Where a wallet looks for relayers: `override_url` (`KENTER_RELAYER`) if
/// given, else every relay in the build's list, at its `/relayer` route. A
/// relay on this computer is reached over http, any other over https.
pub fn candidates(override_url: Option<&str>, relays: &[&str]) -> Vec<String> {
    if let Some(url) = override_url.map(str::trim).filter(|u| !u.is_empty()) {
        return vec![url.to_string()];
    }
    relays
        .iter()
        .map(|host| host.trim().trim_end_matches('/'))
        .filter(|host| !host.is_empty())
        .map(|host| {
            let name = host.rsplit_once(':').filter(|(_, port)| port.chars().all(|c| c.is_ascii_digit())).map_or(host, |(n, _)| n);
            let local = matches!(name, "localhost" | "127.0.0.1" | "[::1]");
            format!("{}://{host}/relayer", if local { "http" } else { "https" })
        })
        .collect()
}

/// One of `candidates`, at random, that serves every one of `contracts`
/// with one fee pool: its client, account, and what it asks in each. They
/// are asked in a new random order on every call, so a wallet that picks
/// for each note spreads its notes over the relayers and none of them sees
/// a whole payment. Each that does not serve is passed over and said why,
/// so a wallet with none learns what each answered.
pub async fn pick(candidates: &[String], contracts: &[&str]) -> Result<(RelayerClient, String, Vec<ServedContract>), String> {
    let mut why = Vec::new();
    for url in shuffled(candidates) {
        match serves_all(url, contracts).await {
            Ok(found) => return Ok(found),
            Err(e) => why.push(e),
        }
    }
    if why.is_empty() {
        return Err("this build lists no relayer".into());
    }
    Err(format!("no relayer can take this spend: {}", why.join("; ")))
}

fn shuffled(candidates: &[String]) -> Vec<&String> {
    use rand::seq::SliceRandom;
    let mut order: Vec<&String> = candidates.iter().collect();
    order.shuffle(&mut rand::thread_rng());
    order
}

async fn serves_all(url: &str, contracts: &[&str]) -> Result<(RelayerClient, String, Vec<ServedContract>), String> {
    accept_url(url)?;
    let client = RelayerClient::new(url);
    let info = client.info().await.map_err(|e| format!("{url}: {e}"))?;
    let mut served = Vec::new();
    let mut account = String::new();
    for c in contracts {
        let (a, s) = accept(url, &info, c, crate::network::built())?;
        if served.first().is_some_and(|f: &ServedContract| f.fee_pool != s.fee_pool) {
            return Err(format!("the relayer at {url} asks for fee notes from two pools for one spend"));
        }
        account = a;
        served.push(s);
    }
    Ok((client, account, served))
}

/// A relayer is reached over https, or on this computer.
pub fn accept_url(url: &str) -> Result<(), String> {
    let refuse = || format!("a relayer is reached over https unless it runs on this computer: {url}");
    // Parsed, not cut at the first ':' or '/': "http://localhost:80@host/"
    // names `host`, with "localhost" as a user name.
    let parsed = reqwest::Url::parse(url).map_err(|_| refuse())?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(format!("a relayer's address carries no user name or password: {url}"));
    }
    let local = matches!(
        parsed.host(),
        Some(url::Host::Domain("localhost"))
            | Some(url::Host::Ipv4(std::net::Ipv4Addr::LOCALHOST))
            | Some(url::Host::Ipv6(std::net::Ipv6Addr::LOCALHOST))
    );
    match parsed.scheme() {
        "https" => Ok(()),
        "http" if local => Ok(()),
        _ => Err(refuse()),
    }
}

/// What a relayer said, checked against the build. Refused: another
/// network, a fee pool the build does not list, an account that is not
/// one, and a redemption fee other than exactly one fee note of the asset.
///
/// The fee goes into the proof, so a relayer naming the whole note would
/// otherwise be paid the whole note. And it is exactly one fee note, never
/// less: a redemption's fee is on the ledger, and relayers charging different amounts would show which one a
/// holder uses.
pub fn accept(
    url: &str,
    info: &Info,
    contract: &str,
    profile: &crate::network::Profile,
) -> Result<(String, ServedContract), String> {
    if info.network != profile.name {
        return Err(format!("the relayer at {url} submits to {}, not {}", info.network, profile.name));
    }
    let served = info
        .contracts
        .iter()
        .find(|s| s.contract == contract)
        .cloned()
        .ok_or_else(|| format!("the relayer at {url} does not serve {contract}"))?;
    let payment = profile
        .private
        .iter()
        .find(|e| e.contract == contract)
        .ok_or_else(|| format!("{contract} is not a contract this build lists"))?;
    let pool = profile
        .private_fees
        .iter()
        .find(|f| f.contract == served.fee_pool && f.asset == payment.asset)
        .ok_or_else(|| format!("the relayer's fee pool {} is not one this build lists for that asset", served.fee_pool))?;
    if stellar_strkey::ed25519::PublicKey::from_string(&info.account).is_err() {
        return Err(format!("the relayer's account {} is not a Stellar account", info.account));
    }
    let fee: i128 = served.redeem_fee.parse().map_err(|_| "the relayer's fee is not a number".to_string())?;
    if fee != pool.denomination as i128 {
        return Err(format!(
            "the relayer asks {fee} of each redemption; this build pays a relayer exactly {}, one fee note",
            pool.denomination
        ));
    }
    Ok((info.account.clone(), served))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::TESTNET;

    const ONE: &str = "CDWPZVJIXMBIZNF53XUEOF37WNLBJZD7B2DU5UCYQ5EHMCUUT44ECEX7";
    const POOL: &str = "CBWF6ZG2MPJZ2CMAS6YUZXO3YBO7MM2J3B3Z6W2R7Y3QZTBUZSON5L7J";

    fn info(fee: &str, pool: &str) -> Info {
        Info {
            network: "testnet".into(),
            account: "GBISQOAE4ADEK3JQXSGWJP6VBQ3WQRGL5JF5RZKQVGQ34CRHB3CGDGI2".into(),
            contracts: vec![ServedContract { contract: ONE.into(), redeem_fee: fee.into(), fee_pool: pool.into() }],
        }
    }

    #[test]
    fn a_relayer_asking_more_than_one_fee_note_is_refused() {
        assert!(accept("u", &info("1000000", POOL), ONE, &TESTNET).is_ok());
        assert!(accept("u", &info("0", POOL), ONE, &TESTNET).is_err(), "less is refused too: the fee shows on the ledger");
        assert!(accept("u", &info("999999", POOL), ONE, &TESTNET).is_err());
        let greedy = accept("u", &info("10000000", POOL), ONE, &TESTNET).unwrap_err();
        assert!(greedy.contains("exactly"), "{greedy}");
        assert!(accept("u", &info("1000001", POOL), ONE, &TESTNET).is_err());
        assert!(accept("u", &info("-1", POOL), ONE, &TESTNET).is_err());
    }

    #[test]
    fn a_relayer_must_name_this_builds_network_pool_and_contract() {
        assert!(accept("u", &info("1000000", ONE), ONE, &TESTNET).is_err(), "a payment pool as fee pool");
        let mut other = info("1000000", POOL);
        other.network = "mainnet".into();
        assert!(accept("u", &other, ONE, &TESTNET).is_err());
        assert!(accept("u", &info("1000000", POOL), POOL, &TESTNET).is_err(), "not a payment contract");
        let mut bad = info("1000000", POOL);
        bad.account = ONE.into();
        assert!(accept("u", &bad, ONE, &TESTNET).is_err());
    }

    #[test]
    fn a_relayer_is_reached_over_https_unless_local() {
        for ok in ["https://relay.example", "http://127.0.0.1:8740", "http://localhost:8740/", "http://[::1]:8740"] {
            assert!(accept_url(ok).is_ok(), "{ok}");
        }
        for bad in [
            "http://relay.example",
            "http://127.0.0.1.example",
            "http://[::1].example",
            "ftp://x",
            "http://localhost:80@relay.evil/",
            "http://[::1]:x@relay.evil/",
            "https://user:pass@relay.example",
        ] {
            assert!(accept_url(bad).is_err(), "{bad}");
        }
    }
}

fn net(e: reqwest::Error) -> ClientError {
    ClientError::Relayer(e.to_string())
}

#[cfg(feature = "wallet")]
mod send {
    use super::{Outcome, PayRequest, RedeemRequest, RelayerClient, Spend};
    use kenter_note::Address;
    use kenter_wallet::private_notes::{PrivateSend, Proved, RelaySend};
    use kenter_wallet::{Result, WalletError};

    fn strkey(a: &Address) -> String {
        match a {
            Address::Account(k) => stellar_strkey::ed25519::PublicKey(*k).to_string().to_string(),
            Address::Contract(h) => stellar_strkey::Contract(*h).to_string().to_string(),
        }
    }

    fn spend(contract: &str, p: &Proved) -> Spend {
        Spend {
            contract: contract.into(),
            root: hex::encode(p.root),
            nullifier: hex::encode(p.nullifier),
            proof: hex::encode(&p.proof),
        }
    }

    /// What the relayer said, as the wallet's error when it was not done.
    fn done(out: Outcome) -> Result<()> {
        match (out.tx, out.error) {
            (Some(_), None) => Ok(()),
            (_, Some(e)) if out.fee_tx.is_some() => Err(WalletError::Chain(format!("the relayer took the fee note, then: {e}"))),
            (_, Some(e)) => Err(WalletError::Chain(format!("the relayer refused: {e}"))),
            (None, None) => Err(WalletError::Chain("the relayer said nothing was sent".into())),
        }
    }

    fn err(e: crate::ClientError) -> WalletError {
        WalletError::Chain(e.to_string())
    }

    impl RelaySend for RelayerClient {
        fn validity_seconds(&self) -> u64 {
            super::RELAYED_VALIDITY_SECONDS
        }

        async fn pay_with_fee(
            &mut self,
            contract: &str,
            pay: &Proved,
            successor: &[u8; 32],
            fee_contract: &str,
            fee: &Proved,
        ) -> Result<()> {
            let request = PayRequest {
                spend: spend(contract, pay),
                successor: hex::encode(successor),
                fee_note: spend(fee_contract, fee),
            };
            done(RelayerClient::pay(self, &request).await.map_err(err)?)
        }
    }

    /// A relayer, for redemptions in one contract.
    pub struct RelayedRedeem {
        pub relayer: RelayerClient,
        pub contract: String,
    }

    impl PrivateSend for RelayedRedeem {
        fn validity_seconds(&self) -> u64 {
            crate::TxBuilder::VALIDITY_SECONDS
        }

        async fn deposit(&mut self, _commitment: &[u8; 32]) -> Result<u64> {
            Err(WalletError::Chain("a relayer does not deposit: a deposit is sent from the holder's account".into()))
        }

        async fn pay(&mut self, _r: &[u8; 32], _n: &[u8; 32], _s: &[u8; 32], _p: &[u8]) -> Result<u64> {
            Err(WalletError::Chain("a relayed payment needs a fee note: see private_notes::pay_relayed".into()))
        }

        async fn redeem(
            &mut self,
            root: &[u8; 32],
            nullifier: &[u8; 32],
            recipient: &Address,
            fee: i128,
            fee_to: &Address,
            proof: &[u8],
        ) -> Result<()> {
            let p = Proved { root: *root, nullifier: *nullifier, proof: proof.to_vec() };
            let request = RedeemRequest {
                spend: spend(&self.contract, &p),
                recipient: strkey(recipient),
                fee: fee.to_string(),
                fee_to: strkey(fee_to),
            };
            done(self.relayer.redeem(&request).await.map_err(err)?)
        }
    }
}

#[cfg(feature = "wallet")]
pub use send::RelayedRedeem;

#[cfg(test)]
mod candidate_tests {
    use super::*;

    #[test]
    fn an_override_is_the_only_candidate() {
        assert_eq!(candidates(Some(" http://127.0.0.1:8740 "), &["relay.example.org"]), vec!["http://127.0.0.1:8740"]);
        assert_eq!(candidates(Some("  "), &["relay.example.org"]), vec!["https://relay.example.org/relayer"]);
    }

    #[test]
    fn each_relay_is_asked_at_its_relayer_route() {
        let mut got = candidates(None, &["relay.example.org", "127.0.0.1:8000", "localhost:9", "other.example.org:8443", " "]);
        got.sort();
        assert_eq!(
            got,
            vec![
                "http://127.0.0.1:8000/relayer",
                "http://localhost:9/relayer",
                "https://other.example.org:8443/relayer",
                "https://relay.example.org/relayer",
            ]
        );
        for url in &got {
            assert!(accept_url(url).is_ok(), "{url}");
        }
    }

    /// Each pick asks the relayers in an order of its own.
    #[test]
    fn the_order_asked_is_new_each_time() {
        let relays: Vec<String> = (0..8).map(|i| format!("r{i}.example.org")).collect();
        let relays: Vec<&str> = relays.iter().map(String::as_str).collect();
        let listed = candidates(None, &relays);
        assert_eq!(listed, candidates(None, &relays), "the list itself keeps its order");
        let first = shuffled(&listed);
        assert!((0..20).any(|_| shuffled(&listed) != first), "always the same order");
        let mut all = shuffled(&listed);
        all.sort();
        let mut want: Vec<&String> = listed.iter().collect();
        want.sort();
        assert_eq!(all, want, "every relayer is still asked");
    }

    #[tokio::test]
    async fn with_no_relayer_the_wallet_is_told_so() {
        let e = pick(&[], &["C"]).await.err().unwrap();
        assert!(e.contains("lists no relayer"), "{e}");
        let e = pick(&["http://127.0.0.1:1/relayer".into()], &["C"]).await.err().unwrap();
        assert!(e.starts_with("no relayer can take this spend: http://127.0.0.1:1/relayer"), "{e}");
    }
}
