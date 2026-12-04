# Kenter and the rules

Most rules about digital money are written about **intermediaries**: someone
who takes your money, holds it, or moves it for you. Whether those rules
apply turns on who controls the money. This page sets out the facts about
Kenter's contracts that answer that question, and puts them next to the
tests regulators use.

::: warning Not legal advice
This page describes how the contracts work. It is not a legal opinion, and
it says nothing about your own position: rules on holding and paying with
digital dollars, on tax and on sanctions apply to you wherever you are.
Regulators decide on the facts of each case.
:::

## The facts

The vault (the mint contract) and the roster are deployed on Stellar's
mainnet. What follows is checkable by anyone, against the source and the
contracts on the ledger (see [Network and contracts](/architecture/network)).

- **No owner and no admin.** Neither contract has an administrator key, an
  owner account, or any function reserved for one. The people who wrote them
  have no more power over them than anyone else.
- **No upgrades.** The code can't be replaced or changed. What the contracts
  do today is what they will always do.
- **Nobody can take the dollars out.** Dollars leave the vault in only three
  ways, each fixed in the code: a note pays whoever redeems it; a print that
  never finished is refunded to the person who started it; and nodes collect
  the fees their prints earned them. There is no withdrawal, sweep or
  recovery function for anyone else.
- **No account, no records of holders.** The vault doesn't know who holds a
  note. A note is a file; holding it is owning it.
- **Fees fixed in the code.** The small fee each print pays to the nodes
  that build it was set when the contract was deployed, and nobody can
  change it. The contracts pay nothing to Kenter's authors.
- **Your keys never leave your device.** The wallet keeps its keys on your
  computer or your Kenter card. No server holds them or can sign for you.

## How the tests read

### United States: FinCEN

FinCEN's 2019 guidance on convertible virtual currency (FIN-2019-G001) says
whether a person who sits between you and your money is a money transmitter
depends on four things: who owns the value, where it is stored, whether the
owner deals with the payment system directly, and whether the person has
total independent control over the value. It treats the owner of an
unhosted wallet, which only its owner controls, as not a money transmitter,
and it applies the same test to decentralized applications and to whoever
owns or operates them.

| FinCEN's question | Kenter |
|---|---|
| Who owns the value? | The holder of the note |
| Where is it stored? | In a contract on the public ledger that nobody controls |
| Does the owner deal with the payment system directly? | Yes: the holder's own wallet prints and redeems on the ledger |
| Does anyone have total independent control over it? | No: there is no admin, owner or upgrade, and the dollars move only when a note is redeemed |

### International standard: FATF

The FATF's 2021 guidance on virtual assets says that software in itself is
not a virtual asset service provider. Its creators, owners or operators can
be, where they keep control or sufficient influence over the arrangement.
Among its signs of that: influence over the assets or the protocol, an
ongoing business relationship with users, and the ability to profit from
the service or to set or change its fees.

| FATF's sign of control | Kenter |
|---|---|
| Influence over the assets | None: nobody can move the vault's dollars |
| Influence over the protocol | None: no admin, no upgrades |
| Setting or changing fees | Not possible: fixed at deployment |
| Profit from the service | The contracts pay nothing to Kenter's authors |

### European Union: MiCA

The EU's Markets in Crypto-Assets Regulation (2023/1114) says, in its recital
22, that crypto-asset services provided in a fully decentralised manner
without any intermediary should not fall within its scope. The service it
regulates closest to Kenter's is custody: holding crypto-assets, or the means
of access to them, on behalf of clients.

| MiCA's question | Kenter |
|---|---|
| Is there an intermediary between you and your money? | Not in the contracts: you deal with the vault directly |
| Does anyone hold your assets, or the keys to them, for you? | No: the note is yours, and your keys stay on your device |

## What this doesn't cover

These tests are about Kenter's contracts. Anyone else involved is judged on
what they do: an exchange you buy USDC from, a shop that takes notes, a
person you pay. USDC itself is issued by Circle, which can freeze it,
including in the vault; that power is Circle's, not Kenter's.

## Sources

- FinCEN, *Application of FinCEN's Regulations to Certain Business Models
  Involving Convertible Virtual Currencies*, FIN-2019-G001, 9 May 2019.
- FATF, *Updated Guidance for a Risk-Based Approach to Virtual Assets and
  Virtual Asset Service Providers*, October 2021.
- Regulation (EU) 2023/1114 on markets in crypto-assets (MiCA), recital 22
  and Article 3(1)(17).
