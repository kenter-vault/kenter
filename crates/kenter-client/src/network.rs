//! Which Stellar network a build talks to, and where.
//!
//! **The network is fixed when the binary is built**: a release built with the `mainnet` feature talks to mainnet
//! and nothing a holder sets can turn it into a testnet client, or the
//! reverse. A runtime switch would let a missing or wrong setting put
//! someone's money on the wrong network.
//!
//! What *can* change at runtime is where the network is reached: the RPC
//! endpoint (a Settings field, or `KENTER_RPC`) and the Horizon endpoint
//! (`KENTER_HORIZON`). A custom endpoint is checked against the build's
//! passphrase before it is trusted ([`check_endpoint`]), so pointing a
//! mainnet build at a testnet server is refused rather than discovered.
//!
//! The mint, the roster and the relays are part of the network, and are
//! baked in at build time: `KENTER_{TESTNET,MAINNET}_MINT`,
//! `KENTER_{TESTNET,MAINNET}_ROSTER` and `KENTER_{TESTNET,MAINNET}_RELAYS`
//! (see `build.rs`). On testnet the contracts can also be overridden at run
//! time (`KENTER_MINT`, `KENTER_ROSTER`), since testnet deployments come and
//! go. On mainnet they cannot: a wallet pointed at somebody else's mint is a
//! wallet that deposits into it. A build made without its contracts refuses
//! to start rather than guessing ([`NetworkConfig::resolve`]).
//!
//! A build may offer notes in several tokens, each with a mint of its own on
//! the one roster ([`MAINNET_TOKENS`]). The list's first entry is the default
//! mint, so a mainnet build needs no `KENTER_MAINNET_MINT`; one that is set
//! must name that same mint.

include!(concat!(env!("OUT_DIR"), "/relays.rs"));

use crate::rpc::SorobanRpcClient;

/// What stands behind a token, which decides what the wallet warns about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenKind {
    /// A regulated issuer's currency token. The issuer can freeze balances.
    Stablecoin,
    /// A custodian's claim on an asset held elsewhere (BTC, ETH): worth what
    /// that custodian, an independent company, will pay out for it.
    Custodial,
    /// The network's own asset. No issuer.
    Native,
}

/// One token a build offers notes in, and the mint that escrows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokenEntry {
    pub code: &'static str,
    pub kind: TokenKind,
    /// The classic asset's issuer; empty for the native asset.
    pub issuer: &'static str,
    pub home_domain: &'static str,
    /// The asset's Stellar Asset Contract.
    pub token: &'static str,
    pub mint: &'static str,
    /// As the mint was deployed, in the token's smallest unit.
    pub node_fee: u64,
    pub decimals: u32,
    /// The smallest sensible note, in the token's smallest unit. Advice: the
    /// mint does not enforce it.
    pub min_note: u64,
}

/// A private-mode contract a build offers: one asset at one denomination.
///
/// The wallet reads the asset and the denomination from the contract itself
/// when it syncs, and refuses a contract whose answers differ from its
/// entry here, so a wrong id cannot show the wrong value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrivateEntry {
    /// The asset's code, as shown.
    pub code: &'static str,
    /// The classic asset's issuer, which a trustline names.
    pub issuer: &'static str,
    /// The asset's Stellar Asset Contract.
    pub asset: &'static str,
    pub decimals: u32,
    /// What one note is worth, in the asset's smallest unit.
    pub denomination: u64,
    /// The private contract.
    pub contract: &'static str,
    /// The proof verifier the contract was built with. The contract names
    /// its verifier itself and can never change it; a wallet checks the two
    /// agree before it uses the contract.
    pub verifier: &'static str,
}

/// A network as compiled into a build.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Profile {
    pub name: &'static str,
    pub passphrase: &'static str,
    /// The RPC endpoint used when nothing overrides it.
    pub rpc: &'static str,
    /// The Horizon endpoint used when nothing overrides it.
    pub horizon: &'static str,
    /// The default mint.
    pub mint: Option<&'static str>,
    /// Every token the build offers, the default first. Empty when the build
    /// has only the one mint above.
    pub tokens: &'static [TokenEntry],
    pub roster: Option<&'static str>,
    /// Whether `KENTER_MINT` / `KENTER_ROSTER` may replace the ids above.
    pub contracts_overridable: bool,
    /// The relays a wallet will reach a selected node through. A node names
    /// its relay in its roster endpoint, and the operator could otherwise
    /// name a host of their own and learn every depositor's IP. Built in,
    /// like the contracts.
    pub relays: &'static [&'static str],
    /// The private-mode contracts, by asset and denomination, smallest
    /// first within an asset. Empty means the build offers no private mode.
    pub private: &'static [PrivateEntry],
    /// Small private contracts whose notes only ever pay a relayer: a
    /// fee note is redeemed whole to the relayer that submits a payment.
    /// Kept apart from `private` so no payment, split or deposit offer
    /// ever uses one. At most one per asset.
    pub private_fees: &'static [PrivateEntry],
}

pub const TESTNET_PASSPHRASE: &str = "Test SDF Network ; September 2015";
pub const MAINNET_PASSPHRASE: &str = "Public Global Stellar Network ; September 2015";

/// The tokens a mainnet build offers notes in, one mint per token, the
/// default first.
///
/// An entry is permanent for every build that ships with it: a mint cannot
/// be closed, so removing one only stops new prints in it.
pub const MAINNET_TOKENS: &[TokenEntry] = &[TokenEntry {
    code: "USDC",
    kind: TokenKind::Stablecoin,
    issuer: "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN",
    home_domain: "circle.com",
    token: "CCW67TSZV3SSS2HXMBQ5JFGCKJNXKZM7UQUWUZPUTHXSTZLEO7SJMI75",
    mint: "CDVTT4LOUXONH77D2TFBI7O5FNOBTPBSJXO2QQRABVB5THNVWM6NPYDX",
    node_fee: 25_000,
    decimals: 7,
    min_note: 70_000_000,
}];

/// Testnet lists none: its deployments come and go, so a testnet build has
/// the one mint from `KENTER_TESTNET_MINT` (or `KENTER_MINT` at run time).
pub const TESTNET_TOKENS: &[TokenEntry] = &[];

/// Test USDC's issuer on testnet.
pub const TESTNET_USDC_ISSUER: &str = "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5";

/// Testnet's private contracts. Listed in the build, unlike its mints: a
/// private wallet holds notes in these and nowhere else, so they are fixed
/// for as long as the deployment lives.
///
/// $10 and $1 in test USDC, depth 32, both beside
/// one verifier.
pub const TESTNET_PRIVATE: &[PrivateEntry] = &[
    PrivateEntry {
        code: "USDC",
        issuer: TESTNET_USDC_ISSUER,
        asset: TESTNET_USDC_SAC,
        decimals: 7,
        denomination: 100_000_000,
        contract: "CCVARZR3INTYBVT6ODDK7M42GP4YWLNKJRT7TLECNVM2NR7B7OM6PBMC",
        verifier: TESTNET_PRIVATE_VERIFIER,
    },
    PrivateEntry {
        code: "USDC",
        issuer: TESTNET_USDC_ISSUER,
        asset: TESTNET_USDC_SAC,
        decimals: 7,
        denomination: 10_000_000,
        contract: "CDWPZVJIXMBIZNF53XUEOF37WNLBJZD7B2DU5UCYQ5EHMCUUT44ECEX7",
        verifier: TESTNET_PRIVATE_VERIFIER,
    },
];

/// The testnet fee pool: $0.10 notes that pay a relayer.
pub const TESTNET_PRIVATE_FEES: &[PrivateEntry] = &[PrivateEntry {
    code: "USDC",
    issuer: TESTNET_USDC_ISSUER,
    asset: TESTNET_USDC_SAC,
    decimals: 7,
    denomination: 1_000_000,
    contract: "CBWF6ZG2MPJZ2CMAS6YUZXO3YBO7MM2J3B3Z6W2R7Y3QZTBUZSON5L7J",
    verifier: TESTNET_PRIVATE_VERIFIER,
}];

/// The verifier every testnet private contract was built with.
pub const TESTNET_PRIVATE_VERIFIER: &str = "CAN6HRBUJQL5YMADPHU63K7BXJPDY5MRKRXCJ7LQ4CUZ4IBIHMCO33Z3";

/// SHA-256 of the verification key of the note circuit at the depth wallets
/// prove at. A verifier for these contracts must hold this key;
/// `contracts/kenter-private/scripts/check-deployed.sh` reads each listed
/// verifier's key back from the ledger and compares.
pub const PRIVATE_VK_SHA256: &str = "b7fe7978ac493a3f0b6fda0757599df8ccf4b0c64dadba8d2bfaa2dfe2984579";

/// Test USDC's Stellar Asset Contract on testnet.
const TESTNET_USDC_SAC: &str = "CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA";

/// Mainnet has no private contracts until an audited verifier exists.
pub const MAINNET_PRIVATE: &[PrivateEntry] = &[];
pub const MAINNET_PRIVATE_FEES: &[PrivateEntry] = &[];

/// A build's default mint: the build environment's, else the list's first.
const fn default_mint(env: Option<&'static str>, tokens: &'static [TokenEntry]) -> Option<&'static str> {
    match env {
        Some(m) => Some(m),
        None if tokens.is_empty() => None,
        None => Some(tokens[0].mint),
    }
}

/// Testnet. Its contracts and relays come from the build environment (or,
/// for the contracts, `KENTER_MINT` / `KENTER_ROSTER` at run time).
pub const TESTNET: Profile = Profile {
    name: "testnet",
    passphrase: TESTNET_PASSPHRASE,
    rpc: "https://soroban-testnet.stellar.org",
    horizon: "https://horizon-testnet.stellar.org",
    mint: default_mint(option_env!("KENTER_TESTNET_MINT"), TESTNET_TOKENS),
    tokens: TESTNET_TOKENS,
    roster: option_env!("KENTER_TESTNET_ROSTER"),
    contracts_overridable: true,
    relays: TESTNET_RELAYS,
    private: TESTNET_PRIVATE,
    private_fees: TESTNET_PRIVATE_FEES,
};

/// Mainnet.
///
/// SDF runs no public mainnet RPC. The default is Ankr's keyless public
/// endpoint, listed in Stellar's own provider directory. Every holder trusts
/// this one endpoint's answers, so it is overridable.
pub const MAINNET: Profile = Profile {
    name: "mainnet",
    passphrase: MAINNET_PASSPHRASE,
    rpc: "https://rpc.ankr.com/stellar_soroban",
    horizon: "https://horizon.stellar.org",
    mint: default_mint(option_env!("KENTER_MAINNET_MINT"), MAINNET_TOKENS),
    tokens: MAINNET_TOKENS,
    roster: option_env!("KENTER_MAINNET_ROSTER"),
    contracts_overridable: false,
    // Empty means a mainnet wallet reaches no node, which fails closed.
    relays: MAINNET_RELAYS,
    private: MAINNET_PRIVATE,
    private_fees: MAINNET_PRIVATE_FEES,
};

/// The network this binary was built for.
pub const fn built() -> &'static Profile {
    if cfg!(feature = "mainnet") {
        &MAINNET
    } else {
        &TESTNET
    }
}

/// Runtime choices of endpoint, and of contracts where the profile allows.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Overrides {
    pub rpc: Option<String>,
    pub horizon: Option<String>,
    pub mint: Option<String>,
    pub roster: Option<String>,
}

impl Overrides {
    /// `KENTER_RPC`, `KENTER_HORIZON`, `KENTER_MINT`, `KENTER_ROSTER`.
    /// Blank values count as unset.
    pub fn from_env() -> Self {
        fn var(k: &str) -> Option<String> {
            std::env::var(k).ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty())
        }
        Overrides {
            rpc: var("KENTER_RPC"),
            horizon: var("KENTER_HORIZON"),
            mint: var("KENTER_MINT"),
            roster: var("KENTER_ROSTER"),
        }
    }

    /// `self`, with any field it leaves unset taken from `fallback`.
    pub fn or(self, fallback: Overrides) -> Self {
        Overrides {
            rpc: self.rpc.or(fallback.rpc),
            horizon: self.horizon.or(fallback.horizon),
            mint: self.mint.or(fallback.mint),
            roster: self.roster.or(fallback.roster),
        }
    }
}

/// Everything a component needs to reach the network, resolved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkConfig {
    pub profile: &'static Profile,
    pub rpc: String,
    pub horizon: String,
    pub mint: String,
    pub roster: String,
}

impl NetworkConfig {
    /// Apply `overrides` to `profile`.
    ///
    /// Refuses, rather than falls back, in the two cases where falling back
    /// would be wrong: a mainnet build with no baked-in contract ids, and a
    /// contract override on a profile that does not allow one.
    pub fn resolve(profile: &'static Profile, overrides: Overrides) -> Result<Self, String> {
        let contract = |what: &str, baked: Option<&'static str>, over: Option<String>, env: &str| {
            match over {
                Some(v) if profile.contracts_overridable => Ok(v),
                Some(v) if Some(v.as_str()) == baked => Ok(v),
                // Another of the build's own mints: a choice among what
                // the build already names, not a mint from outside it.
                Some(v) if what == "mint" && profile.tokens.iter().any(|t| t.mint == v) => Ok(v),
                Some(_) => Err(format!(
                    "{env} is set, but this {} build's {what} is fixed when it is built; \
                     unset it",
                    profile.name
                )),
                None => baked.map(str::to_string).ok_or_else(|| {
                    format!(
                        "this {} build has no {what} contract: it was built without \
                         KENTER_{}_{}{}",
                        profile.name,
                        profile.name.to_uppercase(),
                        what.to_uppercase(),
                        if profile.contracts_overridable {
                            format!(" (or set {env} when running it)")
                        } else {
                            String::new()
                        }
                    )
                }),
            }
        };
        Ok(NetworkConfig {
            profile,
            rpc: overrides.rpc.unwrap_or_else(|| profile.rpc.to_string()),
            horizon: overrides.horizon.unwrap_or_else(|| profile.horizon.to_string()),
            mint: contract("mint", profile.mint, overrides.mint, "KENTER_MINT")?,
            roster: contract("roster", profile.roster, overrides.roster, "KENTER_ROSTER")?,
        })
    }

    /// The build's own network, with the environment's overrides.
    pub fn from_env() -> Result<Self, String> {
        Self::resolve(built(), Overrides::from_env())
    }

    pub fn passphrase(&self) -> &'static str {
        self.profile.passphrase
    }

    /// The tokens this configuration offers, the default first.
    ///
    /// The build's list, unless the mint in use is not on it (a testnet
    /// override, or a build with a single mint from its environment), in
    /// which case there is the one mint and nothing is known about its token.
    pub fn tokens(&self) -> &'static [TokenEntry] {
        if self.profile.tokens.iter().any(|t| t.mint == self.mint) {
            self.profile.tokens
        } else {
            &[]
        }
    }

    /// Every mint to read, redeem and serve on, the default first.
    pub fn mints(&self) -> Vec<&str> {
        match self.tokens() {
            [] => vec![self.mint.as_str()],
            list => list.iter().map(|t| t.mint).collect(),
        }
    }

    /// The listed token a mint escrows, if the mint is listed.
    pub fn token_of(&self, mint: &str) -> Option<&'static TokenEntry> {
        self.tokens().iter().find(|t| t.mint == mint)
    }

    /// An RPC client for this network, with its Horizon set explicitly
    /// rather than guessed from the RPC url.
    pub fn rpc_client(&self) -> SorobanRpcClient {
        SorobanRpcClient::new(&self.rpc, self.profile.passphrase).with_horizon(&self.horizon)
    }
}

/// Ask `rpc_url` which network it serves, and refuse it unless that is
/// `profile`'s.
///
/// The check a custom endpoint has to pass before it is saved. A wrong
/// passphrase is not a connectivity problem: every transaction the client
/// signed would be for a network the endpoint does not serve, and every
/// read would describe somebody else's ledger.
pub async fn check_endpoint(profile: &Profile, rpc_url: &str) -> Result<(), String> {
    let client = SorobanRpcClient::new(rpc_url, profile.passphrase);
    let served = client
        .get_network_passphrase()
        .await
        .map_err(|e| format!("{} did not answer: {e}", client.host_only()))?;
    if served != profile.passphrase {
        return Err(format!(
            "{} serves \"{served}\", not {} (\"{}\")",
            client.host_only(),
            profile.name,
            profile.passphrase
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const NO_IDS: Profile = Profile {
        mint: None,
        roster: None,
        ..MAINNET
    };
    const BAKED: Profile = Profile {
        mint: Some("CMINT"),
        roster: Some("CROSTER"),
        ..MAINNET
    };

    #[test]
    fn a_dev_build_is_testnet() {
        if !cfg!(feature = "mainnet") {
            assert_eq!(built().passphrase, TESTNET_PASSPHRASE);
        }
    }

    #[test]
    fn testnet_takes_every_override() {
        let o = Overrides {
            rpc: Some("https://r".into()),
            horizon: Some("https://h".into()),
            mint: Some("CM".into()),
            roster: Some("CR".into()),
        };
        let c = NetworkConfig::resolve(&TESTNET, o).unwrap();
        assert_eq!((c.rpc.as_str(), c.horizon.as_str()), ("https://r", "https://h"));
        assert_eq!((c.mint.as_str(), c.roster.as_str()), ("CM", "CR"));
    }

    #[test]
    fn defaults_come_from_the_profile() {
        const TESTNET_BAKED: Profile =
            Profile { mint: Some("CMINT"), roster: Some("CROSTER"), ..TESTNET };
        let c = NetworkConfig::resolve(&TESTNET_BAKED, Overrides::default()).unwrap();
        assert_eq!(c.rpc, TESTNET.rpc);
        assert_eq!(c.horizon, TESTNET.horizon);
        assert_eq!((c.mint.as_str(), c.roster.as_str()), ("CMINT", "CROSTER"));
    }

    /// A testnet build made without contracts names both ways to supply them.
    #[test]
    fn testnet_without_contracts_says_how_to_set_them() {
        const BARE: Profile = Profile { mint: None, roster: None, ..TESTNET };
        let e = NetworkConfig::resolve(&BARE, Overrides::default()).unwrap_err();
        assert!(e.contains("KENTER_TESTNET_MINT") && e.contains("KENTER_MINT"), "{e}");
    }

    /// A mainnet build made without its contract ids refuses to start.
    #[test]
    fn mainnet_without_baked_ids_refuses() {
        let e = NetworkConfig::resolve(&NO_IDS, Overrides::default()).unwrap_err();
        assert!(e.contains("KENTER_MAINNET_MINT"), "{e}");
    }

    /// Mainnet contracts cannot be swapped at runtime; endpoints can.
    #[test]
    fn mainnet_contracts_are_fixed_but_endpoints_are_not() {
        let e = NetworkConfig::resolve(
            &BAKED,
            Overrides { mint: Some("CEVIL".into()), ..Default::default() },
        )
        .unwrap_err();
        assert!(e.contains("fixed"), "{e}");

        // Restating the baked id is harmless.
        assert!(NetworkConfig::resolve(
            &BAKED,
            Overrides { mint: Some("CMINT".into()), ..Default::default() }
        )
        .is_ok());

        let c = NetworkConfig::resolve(
            &BAKED,
            Overrides { rpc: Some("https://mine".into()), ..Default::default() },
        )
        .unwrap();
        assert_eq!(c.rpc, "https://mine");
        assert_eq!(c.passphrase(), MAINNET_PASSPHRASE);
    }

    /// Live: the default mainnet endpoint serves mainnet, and is refused
    /// for a testnet build. `cargo test -p kenter-client -- --ignored live_`
    #[tokio::test]
    #[ignore = "needs the network"]
    async fn live_the_default_mainnet_endpoint_passes_its_own_check() {
        check_endpoint(&MAINNET, MAINNET.rpc).await.unwrap();
        let e = check_endpoint(&TESTNET, MAINNET.rpc).await.unwrap_err();
        assert!(e.contains("not testnet"), "{e}");
    }

    #[tokio::test]
    #[ignore = "needs the network"]
    async fn live_a_testnet_endpoint_is_refused_for_mainnet() {
        let e = check_endpoint(&MAINNET, TESTNET.rpc).await.unwrap_err();
        assert!(e.contains("not mainnet"), "{e}");
    }

    /// The private lists are hand-kept too: real addresses, a value per
    /// note, and no contract or value listed twice for one asset.
    #[test]
    fn the_private_lists_are_well_formed() {
        for list in [MAINNET_PRIVATE, TESTNET_PRIVATE, MAINNET_PRIVATE_FEES, TESTNET_PRIVATE_FEES] {
            for (i, e) in list.iter().enumerate() {
                for id in [e.asset, e.contract] {
                    assert!(stellar_strkey::Contract::from_string(id).is_ok(), "{}: {id}", e.code);
                }
                assert!(e.denomination > 0 && e.decimals <= 18, "{}: {}", e.code, e.contract);
                for other in &list[i + 1..] {
                    assert_ne!(e.contract, other.contract);
                    assert!(
                        e.asset != other.asset || e.denomination != other.denomination,
                        "two contracts for {} of {}",
                        e.denomination,
                        e.code
                    );
                }
            }
        }
        // A fee pool is never also a payment pool, and each asset with a
        // fee pool has one, smaller than any of its payment notes.
        for (payments, fees) in [(MAINNET_PRIVATE, MAINNET_PRIVATE_FEES), (TESTNET_PRIVATE, TESTNET_PRIVATE_FEES)] {
            for (i, f) in fees.iter().enumerate() {
                assert!(fees[i + 1..].iter().all(|o| o.asset != f.asset), "two fee pools for {}", f.code);
                for p in payments.iter().filter(|p| p.asset == f.asset) {
                    assert_ne!(p.contract, f.contract);
                    assert!(f.denomination < p.denomination, "{} fee note is not the smallest", f.code);
                }
            }
        }
    }

    /// The list is hand-kept, so its shape is checked here: well-formed
    /// ids, nothing listed twice, and agreement with the build environment.
    #[test]
    fn the_token_lists_are_well_formed() {
        for list in [MAINNET_TOKENS, TESTNET_TOKENS] {
            for (i, t) in list.iter().enumerate() {
                for id in [t.token, t.mint] {
                    assert!(stellar_strkey::Contract::from_string(id).is_ok(), "{}: {id}", t.code);
                }
                match t.kind {
                    TokenKind::Native => assert!(t.issuer.is_empty(), "{}", t.code),
                    _ => assert!(
                        stellar_strkey::ed25519::PublicKey::from_string(t.issuer).is_ok(),
                        "{}: {}",
                        t.code,
                        t.issuer
                    ),
                }
                assert_ne!(t.token, t.mint, "{}", t.code);
                assert!(t.node_fee > 0 && t.min_note > t.node_fee, "{}", t.code);
                for other in &list[..i] {
                    assert!(
                        other.code != t.code && other.token != t.token && other.mint != t.mint,
                        "{} is listed twice",
                        t.code
                    );
                }
            }
        }
        // A release still names the mint in its build environment (the
        // release scripts look for it in the binary). It must be the default.
        if let Some(env) = option_env!("KENTER_MAINNET_MINT") {
            assert_eq!(env, MAINNET_TOKENS[0].mint);
        }
    }

    /// A mainnet build needs no mint in its environment: the list has one.
    #[test]
    fn the_list_supplies_the_default_mint() {
        const LISTED: Profile = Profile { roster: Some("CROSTER"), ..MAINNET };
        if option_env!("KENTER_MAINNET_MINT").is_none() {
            let c = NetworkConfig::resolve(&LISTED, Overrides::default()).unwrap();
            assert_eq!(c.mint, MAINNET_TOKENS[0].mint);
            assert_eq!(c.mints(), MAINNET_TOKENS.iter().map(|t| t.mint).collect::<Vec<_>>());
            assert_eq!(c.token_of(&c.mint).map(|t| t.code), Some("USDC"));
            assert!(c.token_of("CELSEWHERE").is_none());
        }
    }

    /// A mainnet build may be pointed at any mint on its own list, and at
    /// no other.
    #[test]
    fn a_listed_mint_may_be_chosen_but_not_an_outside_one() {
        const SECOND: TokenEntry = TokenEntry { code: "EURC", token: "CEURCTOKEN", mint: "CEURCMINT", ..MAINNET_TOKENS[0] };
        const TWO: &[TokenEntry] = &[MAINNET_TOKENS[0], SECOND];
        const LISTED: Profile =
            Profile { mint: Some(MAINNET_TOKENS[0].mint), tokens: TWO, roster: Some("CROSTER"), ..MAINNET };
        let pick = |mint: &str| {
            NetworkConfig::resolve(&LISTED, Overrides { mint: Some(mint.into()), ..Default::default() })
        };
        let c = pick("CEURCMINT").unwrap();
        assert_eq!(c.mint, "CEURCMINT");
        assert_eq!(c.mints(), vec![MAINNET_TOKENS[0].mint, "CEURCMINT"]);
        assert_eq!(c.token_of(&c.mint).map(|t| t.code), Some("EURC"));
        assert!(pick("CEVIL").unwrap_err().contains("fixed"));
    }

    /// A mint that is not on the list stands alone, with no token details.
    #[test]
    fn an_unlisted_mint_is_the_only_mint() {
        let c = NetworkConfig::resolve(
            &TESTNET,
            Overrides { mint: Some("CM".into()), roster: Some("CR".into()), ..Default::default() },
        )
        .unwrap();
        assert!(c.tokens().is_empty());
        assert_eq!(c.mints(), vec!["CM"]);
        assert!(c.token_of("CM").is_none());
    }

    #[test]
    fn the_mainnet_default_endpoint_is_not_testnets() {
        assert_ne!(MAINNET.rpc, TESTNET.rpc);
        assert!(!MAINNET.rpc.contains("testnet"));
        assert_eq!(MAINNET.horizon, "https://horizon.stellar.org");
    }
}
