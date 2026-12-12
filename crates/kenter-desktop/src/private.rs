//! `kenter private ...`: private-mode commands.
//!
//! The wallet keeps a copy of each private contract's leaves and list of
//! spent notes in `<wallet dir>/private/<contract>.tree`. Both are public;
//! the file shows only that this wallet follows that contract. Notes are in
//! the sealed store with everything else.
//!
//! Every command that uses the tree syncs it first and stops if the leaves
//! do not give the contract's root. Which notes are spent is read from the
//! downloaded list; no command asks the endpoint about one note.

use std::path::{Path, PathBuf};

use kenter_client::{PrivateClient, SorobanRpcClient, TxBuilder};
use kenter_crypto::keypair::StellarKeypair;
use kenter_note::Address;
use kenter_vault::notekey::{NoteScheme, PrivateSecret};
use kenter_vault::SoftVault;
use kenter_wallet::private_notes::{
    self as notes, NoteOrigin, NoteState, PaymentRequest, PrivateNote, PrivateStore, Request, Target,
};
use kenter_wallet::private_files;
use kenter_wallet::private_tree::{TreeCache, TreeState};
use kenter_wallet::FileStore;
use zeroize::Zeroizing;

use crate::prover::ProcessProver;

pub const USAGE: &str = "\
usage: kenter private <command> --contract <C...> [--rpc <url>] [--wallet <dir>] [--vault <file>]
    (the contract may also be named in KENTER_PRIVATE)

    sync                          download the contract's tree and check it
    notes                         list this wallet's notes in the contract
    deposit [--bearer]            pay one denomination in for a new note
    receive [--count <n>]         make notes for someone to pay; prints one request
                                  for all of them (at most 16)
    pay --to <request> [--note <id>]
                                  pay every note the request asks for in this
                                  contract, with held notes picked oldest first
                                  (--note picks one, for a request of one note)
    status --note <id>            where a payment started with a note stands
    clear --note <id>             set aside a payment that did not land in its window
    redeem --note <id> --to <G... or C...>
    handoff --note <id> [--file <path>]
                                  the text that hands a bearer note on,
                                  written to a new file (or printed)
    import --file <path>          take in a note from hand-off text
    settle --note <id>            pay an imported note on to a key of this wallet
    recover [--gap <n>]           find this wallet's notes from the seed alone
                                  (--contract may list several, separated by commas)

    deposit, pay, redeem and settle send a transaction from the account whose
    secret is in KENTER_PAYER_SECRET or --secret-file. The vault passphrase is
    read from standard input.

    With --relayer <url> (or KENTER_RELAYER), pay and redeem go out from the
    relayer's account instead, and need no payer secret. A redemption pays
    the relayer its fee out of the note; a payment spends one fee note per
    note paid, from the fee pool the relayer names. Deposit fee notes with
    --contract <fee pool>.";

pub fn cmd_private(args: &[String]) -> Result<(), String> {
    let Some(command) = args.first().map(String::as_str) else { return Err(USAGE.into()) };
    if !matches!(
        command,
        "sync" | "notes" | "deposit" | "receive" | "pay" | "status" | "clear" | "redeem" | "handoff" | "import"
            | "settle" | "recover"
    ) {
        return Err(USAGE.into());
    }
    let c = common(&args[1..])?;
    let rt = tokio::runtime::Runtime::new().map_err(|e| format!("tokio runtime: {e}"))?;
    rt.block_on(async move {
        match command {
            "sync" => cmd_sync(&c).await,
            "notes" => cmd_notes(&c).await,
            "deposit" => cmd_deposit(&c).await,
            "receive" => cmd_receive(&c).await,
            "pay" => cmd_pay(&c).await,
            "status" => cmd_status(&c).await,
            "clear" => cmd_clear(&c).await,
            "redeem" => cmd_redeem(&c).await,
            "handoff" => cmd_handoff(&c).await,
            "import" => cmd_import(&c).await,
            "recover" => cmd_recover(&c).await,
            _ => cmd_settle(&c).await,
        }
    })
}

/// What the commands take.
struct Common {
    contract: String,
    rpc_url: Option<String>,
    wallet_dir: PathBuf,
    vault: Option<String>,
    secret_file: Option<String>,
    note: Option<String>,
    to: Option<String>,
    file: Option<String>,
    gap: Option<u32>,
    count: Option<u32>,
    bearer: bool,
    /// A relayer's base URL: `pay` and `redeem` go out from its account.
    relayer: Option<String>,
}

fn common(args: &[String]) -> Result<Common, String> {
    let mut contract = std::env::var("KENTER_PRIVATE").ok().filter(|v| !v.trim().is_empty());
    let (mut rpc_url, mut wallet, mut vault, mut secret_file) = (None, None, None, None);
    let (mut note, mut to, mut file, mut bearer) = (None, None, None, false);
    let (mut gap, mut count) = (None, None);
    let mut relayer = std::env::var("KENTER_RELAYER").ok().filter(|v| !v.trim().is_empty());
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--bearer" {
            bearer = true;
            i += 1;
            continue;
        }
        if args[i] == "--secret" {
            return Err(crate::argv_secret_refused("--secret", "KENTER_PAYER_SECRET", "--secret-file"));
        }
        let value = args.get(i + 1).cloned().ok_or_else(|| format!("{} needs a value", args[i]))?;
        match args[i].as_str() {
            "--contract" => contract = Some(value),
            "--rpc" => rpc_url = Some(value),
            "--wallet" => wallet = Some(value),
            "--vault" => vault = Some(value),
            "--secret-file" => secret_file = Some(value),
            "--note" => note = Some(value),
            "--to" => to = Some(value),
            "--file" => file = Some(value),
            "--gap" => gap = Some(value.parse().map_err(|_| "--gap takes a number".to_string())?),
            "--count" => count = Some(value.parse().map_err(|_| "--count takes a number".to_string())?),
            "--relayer" => relayer = Some(value),
            other => return Err(format!("unexpected argument: {other:?}\n\n{USAGE}")),
        }
        i += 2;
    }
    let contract = contract.ok_or("name the private contract with --contract or KENTER_PRIVATE")?;
    let c = Common {
        contract,
        rpc_url,
        wallet_dir: crate::resolve_wallet_dir(wallet)?,
        vault,
        secret_file,
        note,
        to,
        file,
        gap,
        count,
        bearer,
        relayer,
    };
    for one in c.contract.split(',') {
        contract_bytes(one)?;
    }
    Ok(c)
}

fn contract_bytes(contract: &str) -> Result<[u8; 32], String> {
    stellar_strkey::Contract::from_string(contract).map(|c| c.0).map_err(|_| format!("not a contract address: {contract}"))
}

/// A `G...` or `C...` address as the spend contexts take it.
fn address(text: &str) -> Result<Address, String> {
    if let Ok(k) = stellar_strkey::ed25519::PublicKey::from_string(text) {
        return Ok(Address::Account(k.0));
    }
    contract_bytes(text).map(Address::Contract).map_err(|_| format!("not a Stellar address: {text}"))
}

/// The build's network, with the endpoints `--rpc`, `KENTER_RPC` and
/// `KENTER_HORIZON` name. Built from the profile directly: the full network
/// settings also want a mint and a roster, which no private command uses and
/// a build may not have.
fn rpc(c: &Common) -> SorobanRpcClient {
    let profile = kenter_client::network::built();
    let env = kenter_client::Overrides::from_env();
    let url = c.rpc_url.clone().or(env.rpc).unwrap_or_else(|| profile.rpc.to_string());
    let horizon = env.horizon.unwrap_or_else(|| profile.horizon.to_string());
    SorobanRpcClient::new(&url, profile.passphrase).with_horizon(&horizon)
}

/// A client that only reads. Its source account is never used to send.
fn reader(c: &Common) -> PrivateClient {
    PrivateClient::new(TxBuilder::new(rpc(c), StellarKeypair::random()), &c.contract)
}

/// A client that sends from the payer's account.
fn sender(c: &Common) -> Result<PrivateClient, String> {
    let secret = Zeroizing::new(crate::resolve_secret(
        c.secret_file.clone(),
        "KENTER_PAYER_SECRET",
        "the account that sends the transaction",
    )?);
    let payer = StellarKeypair::from_stellar_secret(&secret).map_err(|e| format!("bad payer secret: {e}"))?;
    Ok(PrivateClient::new(TxBuilder::new(rpc(c), payer), &c.contract))
}

/// Brings the copy of the contract's tree up to date, checks it, and saves
/// it (`kenter_wallet::private_files`). A contract this build lists is also
/// checked against its entry.
async fn synced_tree(client: &PrivateClient, wallet_dir: &Path) -> Result<(TreeCache, TreeState, usize), String> {
    let contract = client.contract_id().to_string();
    let listed = kenter_client::network::built().private.iter().find(|e| e.contract == contract);
    let expected = listed.map(|e| private_files::Expected { asset: e.asset, denomination: e.denomination as i128, verifier: e.verifier });
    let s = private_files::synced_tree(client, wallet_dir, &contract, expected)
        .await
        .map_err(|e| e.to_string())?;
    Ok((s.cache, s.state, s.new_leaves))
}

/// The unlocked wallet: the vault, its passphrase, the sealed store and the
/// secret that nk and blinds come from. One passphrase prompt for all four.
struct Unlocked {
    vault: SoftVault,
    pass: Zeroizing<String>,
    store: FileStore,
    secret: PrivateSecret,
}

fn unlock(c: &Common) -> Result<Unlocked, String> {
    let vault_path = crate::resolve_vault_path(c.vault.clone())?;
    let mut vault = SoftVault::open(&vault_path).map_err(|e| e.to_string())?;
    if !vault.has_seed() {
        return Err(format!(
            "{} holds no seed. Create one with: kenter seed generate --vault {}",
            vault_path.display(),
            vault_path.display()
        ));
    }
    let pass = Zeroizing::new(crate::read_passphrase("vault passphrase: ")?);
    let creds = vault.store_credentials(pass.as_bytes()).map_err(|e| e.to_string())?;
    let store = FileStore::open(&c.wallet_dir, creds).map_err(|e| e.to_string())?;
    let secret = PrivateSecret::from_vault(&mut vault, pass.as_bytes()).map_err(|e| e.to_string())?;
    Ok(Unlocked { vault, pass, store, secret })
}

/// Everything a command works with once the tree is synced and the notes'
/// records are corrected from it.
struct Ready {
    w: Unlocked,
    cache: TreeCache,
    state: TreeState,
    target: Target,
}

async fn ready(c: &Common, client: &PrivateClient) -> Result<Ready, String> {
    let mut w = unlock(c)?;
    let (cache, state, _) = synced_tree(client, &c.wallet_dir).await?;
    let network = kenter_client::network::built().name;
    let target = Target::new(network, &c.contract, contract_bytes(&c.contract)?, &state);
    refreshed(&mut w.store, &cache, &target).await?;
    Ok(Ready { w, cache, state, target })
}

/// Corrects the records from a just-synced copy and says what changed.
async fn refreshed(store: &mut FileStore, cache: &TreeCache, target: &Target) -> Result<(), String> {
    let changed = notes::refresh(store, cache, target).await.map_err(|e| e.to_string())?;
    for id in &changed.confirmed {
        println!("note {} is now in the tree", short(id));
    }
    for id in &changed.spent {
        println!("note {} has been spent", short(id));
    }
    for id in &changed.unspent {
        println!("note {} is not spent after all", short(id));
    }
    Ok(())
}

fn short(id: &str) -> &str {
    &id[..id.len().min(12)]
}

/// The note whose id starts with what `--note` gave.
async fn pick(c: &Common, r: &Ready) -> Result<PrivateNote, String> {
    let wanted = c.note.as_deref().ok_or("name the note with --note <id>")?;
    let all = r.w.store.notes().await.map_err(|e| e.to_string())?;
    let mut found = all
        .into_iter()
        .filter(|n| n.target == r.target && n.id().starts_with(wanted))
        .collect::<Vec<_>>();
    match found.len() {
        1 => Ok(found.remove(0)),
        0 => Err(format!("no note in this contract starts with {wanted}")),
        _ => Err(format!("several notes start with {wanted}; give more of the id")),
    }
}

fn state_word(s: NoteState) -> &'static str {
    match s {
        NoteState::Pending => "pending",
        NoteState::Held => "held",
        NoteState::Unsettled => "unsettled",
        NoteState::HandedOn => "handed on",
        NoteState::Spent => "spent",
    }
}

fn print_fullness(state: &TreeState) {
    println!("leaves        {} of {}", state.count, state.capacity());
}

/// Said before every spend that goes out from the user's own account.
/// A relayer that serves `contract`: its client, its account, and what it
/// asks of a spend there.
struct Relaying {
    client: kenter_client::relayer::RelayerClient,
    account: Address,
    account_text: String,
    served: kenter_client::relayer::ServedContract,
}

async fn relaying(url: &str, contract: &str) -> Result<Relaying, String> {
    let (client, account_text, served) = kenter_client::relayer::serving(url, contract).await?;
    Ok(Relaying { account: address(&account_text)?, account_text, client, served })
}

fn tell_relayed(url: &str, r: &Relaying) {
    eprintln!(
        "note: sent through the relayer at {url}, from its account {}.\n      \
         It sees this computer's network address and which spends it sent.",
        r.account_text
    );
}

fn warn_own_account(client: &PrivateClient) {
    eprintln!(
        "warning: this spend is sent from {}, which ties that account to it on the ledger.\n         \
         Private mode hides the payer only once spends go out through a relayer.",
        client.tx().source_address()
    );
}

async fn cmd_sync(c: &Common) -> Result<(), String> {
    let client = reader(c);
    let (_, state, new) = synced_tree(&client, &c.wallet_dir).await?;
    println!("contract      {}", c.contract);
    println!("asset         {}", state.asset);
    println!("denomination  {}", state.denomination);
    println!("verifier      {}", state.verifier);
    print_fullness(&state);
    println!("new leaves    {new}");
    println!("spent         {} note(s)", state.spent);
    println!("root          {}", hex::encode(state.root));
    println!("the leaves give the contract's root");
    Ok(())
}

async fn cmd_notes(c: &Common) -> Result<(), String> {
    let client = reader(c);
    let r = ready(c, &client).await?;
    let all = r.w.store.notes().await.map_err(|e| e.to_string())?;
    let (mut held, mut unsettled, mut waiting) = (0i128, 0i128, 0usize);
    for n in all.iter().filter(|n| n.target == r.target) {
        if n.state == NoteState::Pending && n.origin == NoteOrigin::Received {
            waiting += 1;
        }
        let position = n.position.map(|p| p.to_string()).unwrap_or_else(|| "-".into());
        let key = match &n.key {
            notes::NoteKey::Derived { scheme: NoteScheme::Spend, n } => format!("spend {n}"),
            notes::NoteKey::Derived { scheme: NoteScheme::Bearer, n } => format!("bearer {n}"),
            notes::NoteKey::Imported(_) => "imported".into(),
        };
        println!("{}  {:<9}  position {:<6}  {}", n.id(), state_word(n.state), position, key);
        match notes::payment_status(n, &r.cache, crate::unix_now()).map_err(|e| e.to_string())? {
            Some(notes::PaymentStatus::Pending { until }) if n.is_spendable() => {
                println!("    a payment with this note is pending for another {} s", until - crate::unix_now())
            }
            Some(notes::PaymentStatus::Expired) if n.is_spendable() => {
                println!("    a payment with this note did not land; `clear` sets it aside")
            }
            _ => {}
        }
        match n.state {
            NoteState::Held => held += n.target.denomination,
            NoteState::Unsettled => unsettled += n.target.denomination,
            _ => {}
        }
    }
    println!("held          {held}");
    if unsettled > 0 {
        println!("unsettled     {unsettled}  (whoever handed these over can still spend them; run settle)");
    }
    if waiting > 0 {
        println!("waiting       {waiting} payment request(s) given out and not yet paid");
    }
    print_fullness(&r.state);
    Ok(())
}

async fn cmd_deposit(c: &Common) -> Result<(), String> {
    let mut client = sender(c)?;
    let mut r = ready(c, &client).await?;
    if r.state.count >= r.state.capacity() {
        return Err("the contract's tree is full; deposit into another instance".into());
    }
    let scheme = if c.bearer { NoteScheme::Bearer } else { NoteScheme::Spend };
    let note = notes::deposit(
        &mut r.w.store,
        &mut r.w.vault,
        r.w.pass.as_bytes(),
        &r.w.secret,
        &mut client,
        &r.cache,
        &r.target,
        scheme,
        crate::unix_now(),
    )
    .await
    .map_err(|e| format!("{e}\nthe note was stored before sending; `kenter private notes` will show whether it landed"))?;
    println!("deposited     {} from {}", r.target.denomination, client.tx().source_address());
    println!("note          {}", note.id());
    println!("position      {}", note.position.expect("a landed deposit has a position"));
    Ok(())
}

/// Makes a note in this wallet for someone else to pay for, and prints what
/// to give them. Nothing comes back from the payer: the note shows as held
/// once its commitment is in the tree.
async fn cmd_receive(c: &Common) -> Result<(), String> {
    let count = c.count.unwrap_or(1) as usize;
    if count == 0 || count > notes::MAX_REQUEST_NOTES {
        return Err(format!("--count is from 1 to {}", notes::MAX_REQUEST_NOTES));
    }
    let client = reader(c);
    let mut r = ready(c, &client).await?;
    let mut made = Vec::new();
    for _ in 0..count {
        let note = notes::request_receive(
            &mut r.w.store,
            &mut r.w.vault,
            r.w.pass.as_bytes(),
            &r.w.secret,
            &r.cache,
            &r.target,
            crate::unix_now(),
        )
        .await
        .map_err(|e| e.to_string())?;
        println!("note          {}", note.id());
        made.push(note);
    }
    println!("request       {}", PaymentRequest::of(&made).to_text());
    println!("Give the request to the payer. It is paid once, in this contract only; make another for each payment.");
    println!("Whoever sees it can tell when it is paid, but cannot spend the note.");
    Ok(())
}

async fn cmd_pay(c: &Common) -> Result<(), String> {
    let to = c.to.as_deref().ok_or("give the payment request with --to <text>")?;
    let request = PaymentRequest::from_text(to).map_err(|e| e.to_string())?;
    let relayed = match c.relayer.as_deref() {
        Some(url) => Some((url, relaying(url, &c.contract).await?)),
        None => None,
    };
    let mut client = if relayed.is_some() { reader(c) } else { sender(c)? };
    let mut r = ready(c, &client).await?;
    let here: Vec<usize> =
        (0..request.notes.len()).filter(|i| request.notes[*i].contract == r.target.contract).collect();
    let elsewhere = request.notes.len() - here.len();
    if here.is_empty() {
        return Err(format!("the request asks for no note in this contract; it names {}", request.notes[0].contract));
    }
    if r.state.count >= r.state.capacity() {
        return Err("the contract's tree is full: a payment needs a free leaf. Redeem instead.".into());
    }
    // The notes to pay with: the one named, or held notes picked oldest first.
    let mut chosen: Vec<(usize, PrivateNote)> = Vec::new();
    if c.note.is_some() {
        if here.len() != 1 {
            return Err("--note picks the note for a request of one note; leave it out to pay several".into());
        }
        chosen.push((here[0], pick(c, &r).await?));
    } else {
        let all = r.w.store.notes().await.map_err(|e| e.to_string())?;
        let mine: Vec<PrivateNote> = all.into_iter().filter(|n| n.target == r.target).collect();
        let plan = notes::plan_payment(&mine, &request, |e| notes::position_in(&r.cache, &e.commitment).is_some());
        for i in &plan.paid {
            println!("already paid  note {} of the request", i + 1);
        }
        for (i, id) in &plan.in_flight {
            println!(
                "being paid    note {} of the request, with note {}: `kenter private status --note {}` says whether it landed",
                i + 1,
                short(id),
                short(id)
            );
        }
        let missing = plan.missing.iter().filter(|i| here.contains(i)).count();
        if missing > 0 {
            return Err(format!(
                "the request asks for {} more note(s) in this contract and this wallet holds {} free; deposit more first",
                plan.pay.len() + missing,
                plan.pay.len()
            ));
        }
        for (i, id) in plan.pay {
            let note = mine.iter().find(|n| n.id() == id).expect("planned from these").clone();
            chosen.push((i, note));
        }
    }
    if elsewhere > 0 {
        println!("The request also asks for {elsewhere} note(s) in other contracts; pay those with their --contract.");
    }
    if chosen.is_empty() {
        println!("Nothing left to pay in this contract.");
        return Ok(());
    }
    let prover = ProcessProver::installed().map_err(|e| e.to_string())?;
    let total = chosen.len();
    if let Some((url, mut relay)) = relayed {
        tell_relayed(url, &relay);
        let fee_reader = PrivateClient::new(TxBuilder::new(rpc(c), StellarKeypair::random()), &relay.served.fee_pool);
        let (fee_cache, fee_state, _) = synced_tree(&fee_reader, &c.wallet_dir).await?;
        let network = kenter_client::network::built().name;
        let fee_target = Target::new(network, &relay.served.fee_pool, contract_bytes(&relay.served.fee_pool)?, &fee_state);
        refreshed(&mut r.w.store, &fee_cache, &fee_target).await?;
        let held = r.w.store.notes().await.map_err(|e| e.to_string())?;
        let fees = held.iter().filter(|n| notes::fee_note_for(std::slice::from_ref(n), &fee_target).is_some()).count();
        if fees < total {
            return Err(format!(
                "paying {total} note(s) through a relayer takes {total} fee note(s) of {} and this wallet holds {fees}; \
                 deposit more with --contract {}",
                fee_target.denomination, relay.served.fee_pool
            ));
        }
        for (k, (entry, note)) in chosen.into_iter().enumerate() {
            let paid = notes::pay_relayed(
                &mut r.w.store,
                &mut r.w.vault,
                r.w.pass.as_bytes(),
                &prover,
                &mut relay.client,
                &r.cache,
                &r.target,
                &fee_cache,
                &fee_target,
                &relay.account,
                &note.id(),
                &request.notes[entry],
                &crate::unix_now,
            )
            .await;
            if let Err(e) = paid {
                let before = if k == 0 { String::new() } else { format!("\n{k} of {total} notes were paid before this one.") };
                return Err(format!(
                    "{e}{before}\n`kenter private status --note {}` says whether this one landed; run the same command again to pay the rest.",
                    short(&note.id())
                ));
            }
            println!("paid          note {} through the relayer", short(&note.id()));
        }
        println!("The recipient sees the payment in the tree; there is nothing to send them.");
        return Ok(());
    }
    warn_own_account(&client);
    for (k, (entry, note)) in chosen.into_iter().enumerate() {
        pay_one(&mut client, &mut r, &prover, &note, &request.notes[entry]).await.map_err(|e| {
            if k == 0 {
                e
            } else {
                format!("{e}\n{k} of {total} notes were paid before this one; run the same command again to pay the rest.")
            }
        })?;
    }
    println!("The recipient sees the payment in the tree; there is nothing to send them.");
    Ok(())
}

/// Pays one note of a request.
async fn pay_one(
    client: &mut PrivateClient,
    r: &mut Ready,
    prover: &ProcessProver,
    note: &PrivateNote,
    request: &Request,
) -> Result<(), String> {
    let paid = notes::pay(
        &mut r.w.store,
        &mut r.w.vault,
        r.w.pass.as_bytes(),
        prover,
        client,
        &r.cache,
        &r.target,
        &note.id(),
        request,
        &crate::unix_now,
    )
    .await;
    let position = match paid {
        Ok(p) => p,
        Err(e) => {
            // A payment marked outgoing may have been sent; one refused
            // before that was not, and needs no follow-up.
            let outgoing = PrivateStore::notes(&r.w.store)
                .await
                .map_err(|e| e.to_string())?
                .into_iter()
                .any(|n| n.id() == note.id() && n.paid_to.is_some());
            return Err(if outgoing {
                format!(
                    "{e}\nIf the payment was sent, it is not known yet whether it landed. \
                     `kenter private status --note {}` says where it stands.",
                    short(&note.id())
                )
            } else {
                format!("{e}\nNothing was sent; the note is still held.")
            });
        }
    };
    println!("paid          note {} at position {position}", short(&note.id()));
    Ok(())
}

/// Where a payment started with a note stands: landed, still able to land,
/// or past its window.
async fn cmd_status(c: &Common) -> Result<(), String> {
    let client = reader(c);
    let r = ready(c, &client).await?;
    let note = pick(c, &r).await?;
    let now = crate::unix_now();
    match notes::payment_status(&note, &r.cache, now).map_err(|e| e.to_string())? {
        None if note.state == NoteState::Spent => println!("spent         the note has been spent"),
        None => println!("no payment is outstanding with that note"),
        Some(notes::PaymentStatus::Landed) => println!("landed        the note has been spent"),
        Some(notes::PaymentStatus::SpentElsewhere) => println!(
            "spent         the note was spent, but not by this payment: an earlier spend of it landed instead"
        ),
        Some(notes::PaymentStatus::Pending { until }) => println!(
            "pending       the note is unspent, and the transaction can still land for another {} s",
            until - now
        ),
        Some(notes::PaymentStatus::Expired) => println!(
            "expired       the payment did not land in its window. `kenter private clear` sets it aside so the note \
             can be used again."
        ),
    }
    Ok(())
}

async fn cmd_clear(c: &Common) -> Result<(), String> {
    let client = reader(c);
    let mut r = ready(c, &client).await?;
    let note = pick(c, &r).await?;
    notes::clear_unsent_payment(&mut r.w.store, &r.cache, &r.target, &note.id(), crate::unix_now())
        .await
        .map_err(|e| e.to_string())?;
    println!("cleared       note {} can be used again", short(&note.id()));
    Ok(())
}

/// After a restore from a backup: for every contract the restored notes
/// are in, sync the tree and the list of spent notes and correct the
/// records. A backup's word on what is spent is as old as the backup.
pub(crate) async fn refresh_after_restore(store: &mut FileStore, wallet_dir: &Path) -> Result<(), String> {
    let network = kenter_client::network::built().name;
    let mut targets: Vec<Target> = Vec::new();
    for note in store.notes().await.map_err(|e| e.to_string())? {
        if note.target.network == network && !targets.contains(&note.target) {
            targets.push(note.target);
        }
    }
    let profile = kenter_client::network::built();
    let env = kenter_client::Overrides::from_env();
    let url = env.rpc.unwrap_or_else(|| profile.rpc.to_string());
    let horizon = env.horizon.unwrap_or_else(|| profile.horizon.to_string());
    for target in &targets {
        let rpc = SorobanRpcClient::new(&url, profile.passphrase).with_horizon(&horizon);
        let client = PrivateClient::new(TxBuilder::new(rpc, StellarKeypair::random()), &target.contract);
        let (cache, _, _) = synced_tree(&client, wallet_dir).await?;
        refreshed(store, &cache, target).await?;
    }
    Ok(())
}

async fn cmd_redeem(c: &Common) -> Result<(), String> {
    let to_text = c.to.as_deref().ok_or("give the recipient with --to <G... or C...>")?;
    let to = address(to_text)?;
    if let Some(url) = c.relayer.as_deref() {
        let relay = relaying(url, &c.contract).await?;
        let fee: i128 = relay.served.redeem_fee.parse().map_err(|_| "the relayer's fee is not a number".to_string())?;
        let client = reader(c);
        let mut r = ready(c, &client).await?;
        let note = pick(c, &r).await?;
        tell_relayed(url, &relay);
        // Said before the proof binds it.
        println!("fee           {fee} of the note's {} to the relayer; {} to {to_text}", r.target.denomination, r.target.denomination - fee);
        let prover = ProcessProver::installed().map_err(|e| e.to_string())?;
        let mut send = kenter_client::relayer::RelayedRedeem { relayer: relay.client, contract: c.contract.clone() };
        notes::redeem(
            &mut r.w.store,
            &mut r.w.vault,
            r.w.pass.as_bytes(),
            &prover,
            &mut send,
            &r.cache,
            &r.target,
            &note.id(),
            &to,
            fee,
            &relay.account,
        )
        .await
        .map_err(|e| e.to_string())?;
        println!("redeemed      {} to {to_text}, {fee} of it to the relayer", r.target.denomination - fee);
        return Ok(());
    }
    let mut client = sender(c)?;
    let mut r = ready(c, &client).await?;
    let note = pick(c, &r).await?;
    warn_own_account(&client);
    let prover = ProcessProver::installed().map_err(|e| e.to_string())?;
    notes::redeem(
        &mut r.w.store,
        &mut r.w.vault,
        r.w.pass.as_bytes(),
        &prover,
        &mut client,
        &r.cache,
        &r.target,
        &note.id(),
        &to,
        0,
        &to,
    )
    .await
    .map_err(|e| e.to_string())?;
    println!("redeemed      {} to {to_text}", r.target.denomination);
    Ok(())
}

async fn cmd_handoff(c: &Common) -> Result<(), String> {
    let client = reader(c);
    let mut r = ready(c, &client).await?;
    let note = pick(c, &r).await?;
    // The file is made before the note is given away, so a path that
    // cannot be written refuses the hand-off instead of losing the text.
    // It must be new: the text is never written over something else.
    let mut out = match c.file.as_deref() {
        Some(path) => {
            let mut open = std::fs::OpenOptions::new();
            open.write(true).create_new(true);
            // Readable by its owner only, as the store keeps secrets.
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut open, 0o600);
            Some((path, open.open(path).map_err(|e| format!("{path}: {e}"))?))
        }
        None => None,
    };
    let text = match notes::export_handoff(&mut r.w.store, &mut r.w.vault, r.w.pass.as_bytes(), &r.target, &note.id())
        .await
    {
        Ok(t) => t,
        Err(e) => {
            if let Some((path, file)) = out.take() {
                drop(file);
                let _ = std::fs::remove_file(path);
            }
            return Err(e.to_string());
        }
    };
    if let Some((path, file)) = out.as_mut() {
        use std::io::Write;
        match file.write_all(format!("{}\n", &*text).as_bytes()).and_then(|_| file.sync_all()) {
            Ok(()) => {
                println!("written       {path}");
                println!("Whoever reads that file can spend this note. It no longer counts as yours.");
                println!("Delete the file once the note is handed over.");
                return Ok(());
            }
            Err(e) => eprintln!("{path}: {e}; the text follows instead."),
        }
    }
    eprintln!("Whoever reads the next line can spend this note. It no longer counts as yours.");
    println!("{}", &*text);
    Ok(())
}

async fn cmd_import(c: &Common) -> Result<(), String> {
    // From a file, never the command line: the text is the note.
    let path = c.file.as_deref().ok_or("give the hand-off text in a file: --file <path>")?;
    let text = Zeroizing::new(std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?);
    let client = reader(c);
    let mut r = ready(c, &client).await?;
    let note = notes::import_handoff(&mut r.w.store, &r.cache, &r.target, &text, crate::unix_now())
        .await
        .map_err(|e| e.to_string())?;
    println!("imported      note {}", note.id());
    println!("unsettled: whoever handed it over can still spend it.");
    println!("Make it yours with: kenter private settle --note {}", short(&note.id()));
    Ok(())
}

/// Pays an unsettled note for a fresh note of this wallet's own.
async fn cmd_settle(c: &Common) -> Result<(), String> {
    let mut client = sender(c)?;
    let mut r = ready(c, &client).await?;
    let note = pick(c, &r).await?;
    if note.state != NoteState::Unsettled {
        return Err(format!("that note is {}; only an unsettled note needs settling", state_word(note.state)));
    }
    if r.state.count >= r.state.capacity() {
        return Err("the contract's tree is full: settling needs a free leaf. Redeem instead.".into());
    }
    warn_own_account(&client);
    let prover = ProcessProver::installed().map_err(|e| e.to_string())?;
    let own = notes::request_receive(
        &mut r.w.store,
        &mut r.w.vault,
        r.w.pass.as_bytes(),
        &r.w.secret,
        &r.cache,
        &r.target,
        crate::unix_now(),
    )
    .await
    .map_err(|e| e.to_string())?;
    notes::pay(
        &mut r.w.store,
        &mut r.w.vault,
        r.w.pass.as_bytes(),
        &prover,
        &mut client,
        &r.cache,
        &r.target,
        &note.id(),
        &Request::of(&own),
        &crate::unix_now,
    )
    .await
    .map_err(|e| {
        format!(
            "{e}\nThe new note {} was stored first; `kenter private notes` shows it held once the payment lands.",
            short(&own.id())
        )
    })?;
    let (cache, _, _) = synced_tree(&client, &c.wallet_dir).await?;
    refreshed(&mut r.w.store, &cache, &r.target).await?;
    println!("settled       note {} replaces it", own.id());
    Ok(())
}

/// Finds the wallet's notes in the contracts named, from the seed alone:
/// its deposits and every note it was paid. For a wallet whose store was
/// lost and that has no backup.
async fn cmd_recover(c: &Common) -> Result<(), String> {
    let mut w = unlock(c)?;
    let network = kenter_client::network::built().name;
    let mut synced = Vec::new();
    for contract in c.contract.split(',') {
        let client = PrivateClient::new(TxBuilder::new(rpc(c), StellarKeypair::random()), contract);
        let (cache, state, _) = synced_tree(&client, &c.wallet_dir).await?;
        let target = Target::new(network, contract, contract_bytes(contract)?, &state);
        synced.push((target, cache));
    }
    let contracts: Vec<(&Target, &TreeCache)> = synced.iter().map(|(t, cache)| (t, cache)).collect();
    let gap = c.gap.unwrap_or(notes::RECOVERY_GAP);
    println!("looking for this wallet's notes; this takes a while");
    let found = notes::recover_from_seed(
        &mut w.store,
        &mut w.vault,
        w.pass.as_bytes(),
        &w.secret,
        &contracts,
        gap,
        crate::unix_now(),
    )
    .await
    .map_err(|e| e.to_string())?;
    println!("found         {} note(s), {} already known", found.found.len(), found.known);
    println!("next index    {}", found.next_note_index);
    println!("Notes that came by hand-off cannot be found from the seed: they need a backup.");
    println!("A request not yet paid is found by a later run, once it is.");
    println!("A note made after more than {gap} unused indices in a row is missed; --gap looks further.");
    if gap < notes::RECOVERY_GAP {
        println!(
            "A restored wallet makes no new note until a scan with --gap {} or more has run.",
            notes::RECOVERY_GAP
        );
    }
    Ok(())
}
