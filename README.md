classic cypherium(fork from go.mod brunch)

cypher Tutorial
===

Public iP for VPS is needed
--
Your ip of your machine or VPS which used to deploy cypher node  must be `public IP`.such AWS ec2 which has `public IP` to deploy your cypher node!
Please open 8000,6000,9090,7100 ports for UDP and TCP rule for VPS.

Go version
--
Install Go 1.27 or newer to build the source.
 ```
wget https://dl.google.com/go/go1.27.3.linux-amd64.tar.gz
tar -C /usr/local -zxvf go1.27.3.linux-amd64.tar.gz
 ```

The Go module declares Go 1.27.0 as its minimum version.
If `GO111MODULE=off` was previously saved globally, remove that override once:

```
go env -u GO111MODULE
```

On Linux, `make cypher` requires the Rust 1.99.0 toolchain and Cargo on the
build host. It builds the STARK worker with its locked dependencies and links
it into `build/bin/cypher`. The first build needs the Cargo crate cache or
access to crates.io. The leanVM source at revision
`06e5c9cd6981103786f9d0a17324241b559a50d3` and the existing ML-DSA guest ELF
are checked against `build/stark-qc/SHA256SUMS` before the build. The worker
starts from the running `cypher` executable in a separate process, so the
same deployment carries the prover and verifier. Distribute `build/bin/cypher`
as the single executable. A Rust or Go change is built with the same command.
By default the worker targets the build host's CPU features, as in the
standalone build. For deployment across different CPUs, set `RUSTFLAGS` to a
common supported target and measure proof generation on that target.

Bls crypto gmplib 
--
 ``` 
apt-get update && apt-get install -y gcc cmake libssl-dev openssl libgmp-dev bzip2 m4 build-essential git curl gcc libc-dev wget texinfo

wget https://ftp.gnu.org/gnu/gmp/gmp-6.1.2.tar.bz2
tar -xjf gmp-6.1.2.tar.bz2
cd gmp-6.1.2
./configure --prefix=/usr --enable-cxx --disable-static --docdir=/usr/share/doc/gmp-6.1.2
sudo make  
sudo make html  
sudo make check  
sudo make install  
sudo make install-html 
sudo cp -rf /usr/lib/libgmp* /usr/local/lib/
 ``` 
Install the openssl
--

for linux
 ```
sudo apt-get install openssl
sudo apt-get install libssl-dev
 ```
for mac:
 ```
git clone https://github.com/openssl/openssl
cd openssl
sudo ./config --prefix=/usr/local/openssl
make
make install
openssl version
 ```
Download repository
---
 We suggest you switch your computer account to root account
 #### 1. Install Git:
   for linux,run follow command:
    ```
   sudo apt-get install git  
    ```

   for mac,visit follow URL to install:
    ```
    http://sourceforge.net/projects/git-osx-installer/
    ```
 #### 2. Open the terminal and clone repository:
 ```
  git clone https://github.com/cypherium/cypher.git
  cd cypher
  ls
  make cypher
 ```
Tips:according to you system,please copy `./crypto/bls/lib/yoursystem/*` to `./crypto/bls/lib/` for bls library.

 Run the cypher
 ---

 #### init database
 ```
./build/bin/cypher --datadir chaindbname init ./genesis.json
 ```
 #### run node
 ```
./build/bin/cypher --verbosity 4 --rnetport 7100 --syncmode full  --nat="none --ws --ws.addr="0.0.0.0" --ws.port 8546  --ws.origins "*" --http.corsdomain "*" --http.addr 0.0.0.0 --http --http.api eth,web3,net,txpool --port 6000 --http.port 8000 --targetgaslimit "3758096384" --datadir chaindbname --networkid 16166 --gcmode archive --datadir chaindbname --bootnodes enode://a294a4d23b3c0671eac267ae0df03487e79ae58f52b668514e3510a292a13853dd3070deb6f703fe2c92a68609fcfd603cd6e7cf6ddb418fa523612285219293@218.185.241.185:30301 console
 ```
 #### start up parameters help
    
   The IPC interface is enabled by default and exposes all the APIs supported by `cypher`,
    whereas the HTTP and WS interfaces need to manually be enabled and only expose a
    subset of APIs due to security reasons. These can be turned on/off and configured as
    you'd expect.
    
   HTTP based JSON-RPC API options:
    
   * `--addr` HTTP-RPC server listening interface (default: `localhost`)
   * `--rpcport` HTTP-RPC server listening port (default: `8000`)
   * `--port` P2P listening port (default: `6000`)
   * `--api` API's offered over the HTTP-RPC interface (default: `eth,net,web3`)
   * `--corsdomain` Comma separated list of domains from which to accept cross origin requests (browser enforced)
   * `--ws` Enable the WS-RPC server
   * `--wsaddr` WS-RPC server listening interface (default: `localhost`)
   * `--wsport` WS-RPC server listening port (default: `8000`)
   * `--wsorigins` Origins from which to accept websockets requests
   * `--rpcapi` API's offered over the IPC-RPC interface (default: `admin,debug,eth,miner,net,personal,shh,txpool,web3`)
   * `--ipcpath` Filename for IPC socket/pipe within the datadir (explicit paths escape it)
   * `--nat value`  NAT port mapping mechanism (any|none|upnp|pmp|extip:<IP>) (default: "any")
   * `--rnetport` Committee consensus port(default: `7100`)
   * `--verbosity` Output log level,max value is 6(default: `4`)
   * `--datadir` Data directory for the databases and keystore
   * `--networkid` Network identifier (16162=mainNet)
   * `--datadir` Blockchain garbage collection mode ("full", "archive") (default: "full")
   * `--bootnodes`  The first time a node connects to the network it uses one of the predefined bootnodes. Through these bootnodes a node can join the network and find other nodes.
   * `--mine`  Enable mining	
   * `--console` Start an interactive JavaScript environment
    
   You'll need to use your own programming environments' capabilities (libraries, tools, etc) to
   connect via HTTP, WS or IPC to a `cypher` node configured with the above flags. You
   can reuse the same connection for multiple requests!
    
   **Note: Please understand the security implications of opening up an S based
   transport before doing so! Hackers on the internet are actively trying to subvert
   Cypherium nodes with exposed APIs! Further, all browser tabs can access locally
   running web servers, so malicious web pages could try to subvert locally available
   API
    
Congratulations! You have started cypherium node successfully!

With the database up and running, try out these commands
--

#### 1. eth.txBlockNumber
Check the transaction block height.
#### 2. personal.newAccount("cypher2019xxddlllaaxxx")
New one account,Among " " your should assign one password.

#### 3. net
List the peer nodes's detail from  P2P network.
#### 4. admin.peers
List the number of peer nodes from  P2P network.
#### 5. eth.accounts
List all the accounts
#### 6. eth.getBalance(...)
Get the balance by specify one account.
eth.getBalance("0x2dbde7263aaaf1286b9c41b1138191e178cb2fd4")
   The string of “ 0x2dbde7263aaaf1286b9c41b1138191e178cb2fd4” is your wallet account.
This wallet account string you shoud copy and store it when you executiong comand
 “ personal.newAccount(...) “; also your can using command “ eth.accounts ” to find if from  serveal acccounts.

Txpool
--
#### 1. txpool.status
List count of pending and queued transactions.
#### 2. txpool.content
List all transactions int txpool.


Manual send transaction demonstration
--
#### 1. Guarantee you have two account
Check this through “eth.accounts”.If you do not have,please new two accouts by using comand “ personal.newAccount() “
#### 2. check your account balance
```
 eth.getBalance("0x461f9d24b10edca41c1d9296f971c5c028e6c64c")
 eth.getBalance("0x01482d12a73186e9e0ac1421eb96381bbdcd4557")
```
#### 3. unlock your account
```
personal.unlockAccount("0x461f9d24b10edca41c1d9296f971c5c028e6c64c")
```
#### 4. sendTransaction
```
eth.sendTransaction({from:'461f9d24b10edca41c1d9296f971c5c028e6c64c',to: '01482d12a73186e9e0ac1421eb96381bbdcd4557', value: 1000000000000000000})
```
#### 5. wait several seconds to checkout balance
```
 eth.getBalance("0x461f9d24b10edca41c1d9296f971c5c028e6c64c")
 eth.getBalance("0x01482d12a73186e9e0ac1421eb96381bbdcd4557")
```
RUN:Operator miner functions
---
#### 1. miner.start(1, "0x2dbde7263aaaf1286b9c41b1138191e178cb2fd4")
First param 1 is for threads accord to you computer power;Second param is "0x2dbde7263aaaf1286b9c41b1138191e178cb2fd4" is your account.You must be enter your password.


#### 2. miner.status()
After miner.start(),your can check your current status or your current node role by using function for miner.status():

You will wait minimum 1 hour to check with command function for miner.status() to confirm whether your node have been promoted successfully.
If you are node accounts status is "I'm committee member, Doing consensus." or "I'm leader, Doing consensus."your account have been chosen into committee successfully:


Finally,after waiting about 1 hour you can check you account’s balance through function for eth.getBalance()
#### 3. miner.content()
You can check miner’s candidate from yourself and other nodes.


#### 4. miner.stop()
Stop the to find candidate to take part in consensus.

More APIs
---
[ref eth apis](https://geth.ethereum.org/docs)

## Post-quantum rollout status

| Phase | Implementation and verification |
| --- | --- |
| P0 — Wallet verification and transport | A 21-node local rehearsal activated the ML-DSA-44 precompile and verified the fork boundary. The reference wallet passed integration tests. Committee transport uses ML-KEM-768 with X25519, and hybrid RLPx combines ML-KEM-768 with secp256k1 ECDHE. |
| P1 — Validator dual signing | All 21 validators registered their ML-DSA-44 keys in the local rehearsal. Every node verified the same BLS and ML-DSA-44 quorum certificates at and after the activation boundary. |
| P2 — Native PQ transactions, balance migration, and STARK QCs | Native ML-DSA-44 transactions and the ECDSA commitment and reveal migration passed network rehearsals. The existing test chain finalized STARK-backed blocks from Tx 390366 through 390368. At 390368 all 21 nodes returned the same successful receipt for an ML-DSA-44 transfer within 74.34 seconds of submission. |
| P3 — PQ signatures by default | A separate 21-node rehearsal verified ML-DSA-only HotStuff consensus, the ordinary ECDSA spending freeze, and historical synchronization. |
| P4 — Retire legacy authentication for new activity | A separate 21-node rehearsal verified PQ node identities, peer authentication, and the legacy cutoff. Historical verification continues under each block's original rules. |

The existing isolated 21-node chain exercised P0 and P1 at Tx 390000 and
390020, then P2, P3 and P4 at Tx 390154, 390161 and 390169. STARK QCs were
enabled at Tx 390366. Leaders can publish a native ML-DSA QC if the prover
fails within the active view. The test configuration uses a five-block
commitment maturity period. Production heights and migration windows require
a release decision. FN-DSA is still pending.

## Post-quantum wallet reference

`contracts/pqwallet/wallet.sol` contains an ML-DSA-44 wallet and a CREATE2 factory.
The wallet can authorize native transfers and contract calls once the chain's
`PQBlock` enables the verifier at `0xc0de`. The wallet keeps its public key in
contract storage and uses a standard 20-byte contract address.

1. Deploy `PQWalletFactory` from the bytecode in `contracts/pqwallet/compiled.json`.
   Call `computeAddress(publicKey, salt)` with the 1,312-byte public key and a
   32-byte salt. Call `deploy(publicKey, salt)` on the same factory. Include
   native funds in the deployment or send them to the resulting wallet address.
2. Read the wallet's `nonce()` and call
   `executionDigest(nonce, to, value, data)`. Sign the returned 32 bytes with
   pure ML-DSA-44 and the context bytes `CPH-PQW-v1`. The digest binds the action
   to the chain ID, wallet address, nonce, recipient, value, and call data.
3. Submit `execute(to, value, data, signature)` with the 2,420-byte signature.
   The ECDSA account submitting the transaction pays gas, and `value` is debited
   from the wallet. The wallet nonce advances on success. A reverting target
   leaves the nonce and the wallet balance as they were before the call.

Rebuild the ABI and bytecode from the repository root with Solidity 0.8.19.

```sh
solc --evm-version istanbul --optimize --optimize-runs 200 --metadata-hash none \
  --combined-json abi,bin contracts/pqwallet/wallet.sol > contracts/pqwallet/compiled.json
go test ./contracts/pqwallet
```

## Validator ML-DSA-44 key setup

```sh
cypher --datadir /path/to/validator account pq-keygen <validator-address>
```

Use the address of an existing Ed25519 validator account and enter its
current passphrase. The command prints the 1,312-byte ML-DSA-44 public key
for registration. Repeating the command prints the same public key.

The private seed is stored in the account's encrypted key file under
`mldsacrypto`, using scrypt and AES-256-GCM with a separate salt and nonce.
The existing address and encrypted Ed25519 key are preserved when enrolling.
Keep an encrypted backup of the updated file. Use the updated binary when
changing the passphrase or exporting the account so the backup retains both
keys.

### Register validator keys on-chain

Schedule `pqKeyRegistrationBlock` at a transaction-block height before
`pqConsensusBlock`. On each validator, use its local Unix IPC to obtain the
public proof with `miner.validatorPQProof(address, passphrase)`. The proof
binds both keys and the validator's coinbase to the transaction genesis
and chain ID.

Collect the proofs for unregistered members and submit the array using
`miner.stagePQKeys(proofs)` on the nodes that may propose the registration.
Each submission stages a batch of up to 21 proofs in that node's memory.
After the start height, its next proposal can include the batch in one
key block. The finalized block upgrades the roster entries to `pq1:`
and preserves the validators and their coinbases and network addresses.
Check the result with `eth_committeeMembers` before scheduling dual
quorum certificates. A sync node can reconstruct the roster from the
registration block.

During the registration window, a candidate miner with an ML-DSA-44 key
presents its proof as part of the proof-of-work candidate. Legacy
candidates are accepted during that window. Once the scheduled
`pqConsensusBlock` is active, new candidates must carry both proofs.

### Optional post-quantum HotStuff votes

After registration, a validator with the matching keystore key adds an
ML-DSA-44 signature to its HotStuff Prepare vote. `miner.start` loads the
key using the validator's passphrase. A replica begins sending the
signature when the committee for its vote includes the registered key.

The vote digest binds the transaction genesis, chain ID, signing key
block, transaction height, and exact proposal bytes. Key-state and
transaction-state signatures use the ML-DSA contexts `CPH-HS-K-v1` and
`CPH-HS-T-v1`, respectively. The leader verifies the optional signature
against the registered key and keeps valid signatures in signer order. From
`pqConsensusBlock`, both BLS and ML-DSA-44 are required for the NewView and
Decide quorums.

### Enable ML-DSA authentication for rnet

After all current validators have registered their keys, restart them together
with `--rnet.pqauth` and load their validator accounts with `miner.start`.
This setting enables the v2 rnet handshake. It retains ML-KEM-768 and X25519
for encryption and authenticates committee traffic using the registered
ML-DSA-44 keys. The transcript binds the transaction genesis and chain ID.
The handshake rejects BLS-only peers and plaintext. Sessions are checked
against the current roster when carrying messages, including after a rotation.

Candidate miners using v2 can still answer encrypted reachability checks
before they join the committee. Consensus traffic requires registered keys at
both endpoints. Nodes without the flag continue to use the v1 transport.
Block synchronization over devp2p uses its existing independent connection.

### Native ML-DSA transactions

`pqTxBlock` activates transaction type `0x50`. A funded native ML-DSA-44
account pays its own fees and can transfer value, call contracts, or deploy
contracts. Use `types.PQAddress` to derive the 20-byte account address and
`types.SignPQTransaction` to sign a transaction offline. Submit it with
`ethclient.SendTransaction` or send the raw bytes to `eth_sendRawTransaction`.

The raw format is `0x50 || RLP([chainId, nonce, gasPrice, gas, to, value,
input, paramId, publicKey, signature])`. Contract creation uses an empty `to`.
The parameter ID is `0x02`, the public key is 1,312 bytes, and the signature
is 2,420 bytes. Sign `Keccak256(0x50 || RLP(the same list without signature))`
using pure ML-DSA-44 with context `CPH-PQTX-v1`. The sender address uses the
last 20 bytes of `Keccak256("CPH-PQ-ADDR-v1" || 0x02 || publicKey)`.

The fixed signature overhead is 277,776 gas. Add it to the ordinary
execution estimate from `eth_estimateGas`. A plain transfer uses 298,776 gas.
The pool accepts the type when the next transaction block reaches the fork.
RPC transaction responses provide `type`, `chainId`, `paramId`, `publicKey`,
and `signature`. Receipts for this type carry `type: "0x50"`. Raw transaction
RPCs return the same envelope used by `eth_sendRawTransaction`.

### ECDSA balance migration

During the window from `pqTxBlock` through the block before `pqDefaultBlock`,
users can move funds with a regular legacy transfer to their native PQ address.
The protocol also supports preparing a recovery before the freeze and claiming
the remaining native balance after it. Set `pqDefaultBlock` only after PQ
consensus is scheduled and the migration window and `pqMigrationDelayBlocks`
have been announced. The delay counts transaction blocks. The node rejects a
change to that delay after the freeze has taken effect.

For commit and reveal, use a funded ML-DSA-44 destination account for both
fees. The user performs the following steps with their own keys.

1. Generate a private, cryptographically random 32-byte salt. Offline, use
   `types.SignPQMigrationProof` with the old ECDSA key, chain ID, destination
   address, and salt. Save the exact proof privately. It contains the old
   uncompressed public key (65 bytes), salt (32), and ECDSA signature (65).
2. Derive the commitment with `types.PQMigrationCommitment`. Use the
   destination's ML-DSA key with `types.SignPQMigrationCommit` and submit
   `0x51` before the freeze. This transaction publishes only the commitment
   and the destination's ordinary ML-DSA transaction fields.
3. Wait until the freeze block has finalized and the chain has reached at
   least the commitment's block height plus `pqMigrationDelayBlocks`. Use
   `types.SignPQMigrationReveal` with the same destination key and the saved
   proof. Submit `0x52`. The protocol consumes its commitment and transfers
   the old account's remaining native balance in one state transition.

Both types use the `0x50` payload layout with their own type byte, zero value,
and the system address `0x000000000000000000000000000000000000c0df` as `to`.
The input is the 32-byte commitment for `0x51` and the saved proof for `0x52`.
The transaction and receipt envelopes use the typed encoding in [EIP-2718](https://eips.ethereum.org/EIPS/eip-2718).
The type byte is included when signing the ML-DSA transaction. The old key signs
`Keccak256(0x52 || RLP(["CPH-MIG-REVEAL-v1", chainId, destination, salt]))`.
The commitment is `Keccak256("CPH-MIG-v1" || source || destination || proof)`.
`types.PQMigrationCommitSlot` and `types.PQMigrationCompletedSlot` give the
keys to query with `eth_getStorageAt` at the system address. Registration
stores the commitment height plus one. A consumed entry is zero and a migrated
source's completed flag is one. At the current gas schedule, the maximum
intrinsic gas is 320,952 for a Commit and 337,792 for a Reveal.

The prior commitment only protects a destination if nobody could produce a
competing proof before the freeze. An exposed public key alone cannot create a
valid commitment because the commitment includes the secret ECDSA proof. A
compromised private key can authorize a competing commitment while the window
is open. The rule covers the native balance of an ECDSA account without code.
Token balances, NFTs and contract ownership need their own migrations. Update
payment destinations after migration. Each old address can reveal successfully
once.

### PQ default fork

`pqDefaultBlock` is a transaction block height. Starting at that height,
HotStuff uses the registered ML-DSA-44 keys for NewView and Prepare votes,
the leader's Prepare signature, and the Decide certificate. The block
certificate keeps the v2 envelope with a zero BLS length and one ML-DSA
signature per selected signer. Blocks from prior phases retain their
original BLS or dual-signature verification rules. Ordinary ECDSA
transactions and new migration commitments freeze at the same height.
Valid pre-freeze commitments can still be revealed by a PQ fee payer.

Committee connections require authenticated rnet v2 as soon as the node's
next transaction block is at the fork height. Established sessions without
ML-DSA authentication are rejected and replaced when traffic resumes.
Register the ML-DSA keys and load the validator accounts before the cutover.
When the chain schedules `pqDefaultBlock`, full nodes require hybrid ML-KEM
on RLPx from startup so block synchronization is ready before the cutover.

RLPx and peer discovery still use secp256k1 node identities. Validator
admission still uses the chain-bound BLS and ML-DSA key-possession proof.
The EVM still provides its existing `ecrecover` and BN256 precompiles.
These paths are outside the PQ-only HotStuff certificate rule.

### Retiring legacy authentication for new blocks

`pqRetireLegacyBlock` is a transaction block height after `pqDefaultBlock`.
Allow time for users to claim prior migration commitments before scheduling
it. From that height, the chain rejects Reveal transactions and requires
ML-DSA-only ownership proofs for new committee candidates. Registered committee
members retain their existing roster identifiers and ML-DSA keys. The legacy
registration batch closes. EVM calls to `ecrecover` and the three BN256
precompiles fail explicitly, so inventory and migrate affected contracts
before enabling the rule. Historical blocks keep their original verification
and EVM rules during full sync.

Before distributing a schedule, call `admin.preparePQPeer()` over each node's
local IPC. It creates or loads the independent ML-DSA node key and returns a
`pqenode://<id>@<ip>:<tcp-port>` endpoint. Keep a backup of the private
`nodekey-mldsa` in the instance directory, and distribute the public endpoints
used by the static, trusted and bootstrap peer lists.
For inbound discovery, configure the advertised IP with an explicit listen IP
or `--nat extip:<ip>`.

Nodes with a retirement schedule use mutual ML-DSA authentication and hybrid
ML-KEM-768 plus X25519 in TLS 1.3 from startup. Schedule the networking restart
together so peers use the provisioned identities. Peer discovery exchanges
signed endpoint records inside these authenticated connections. It starts
from known PQ endpoints, and it does not open the legacy UDP discovery ports.
`--nodiscover` limits the node to manually configured peers. The original
secp256k1 node key does not derive the PQ identity.

## Post-quantum monitoring

Start the node with `--metrics --metrics.addr 127.0.0.1 --metrics.port 6060`.
Use a distinct metrics port for each node on the same host. The server exposes
JSON at `/debug/metrics` and Prometheus text at `/debug/metrics/prometheus`.
Prometheus metric names use underscores in place of slashes.

| Metric | What to monitor |
|---|---|
| `chain/head/block`, `chain/head/keyblock` | Local canonical transaction and key block heights. Alert on a stalled transaction head during expected block production when it stays unchanged for three times the usual interval. |
| `chain/head/signinfo/{signature,mask}/bytes` | Signature and signer bitmap sizes at the current transaction head. |
| `p2p/rlpx/peers/{hybrid,legacy}`, `rnet/kcp/sessions/{hybrid,legacy}` | Active devp2p peers and registered rnet sessions by negotiated transport. Rnet may have multiple sessions to one peer. |
| `p2p/rlpx/handshake/{hybrid,legacy,failed}`, `rnet/kcp/handshake/{hybrid,legacy,failed}` | Local negotiation outcomes for each transport. Divide the increase in failures by the increase in all three counters over the same interval. An rnet fallback contributes one outcome and increments `rnet/kcp/handshake/fallback`. An outbound legacy KCP selection can be counted before the remote responds. |
| `p2p/rlpx/handshake/{pq_required,invalid_pq_extension}`, `p2p/rlpx/hello/failed` | Strict-policy rejections, malformed PQ extensions, and failed devp2p Hello exchanges after encryption negotiation. |
| `rnet/kcp/handshake/{pq_required,listener_busy}`, `rnet/kcp/pq/{identity_rejected,records_rejected}` | Strict-policy rejections, accepts dropped at the handshake concurrency limit, failed PQ identity checks, and rejected encrypted records. |
| `rnet/kcp/handshake/mldsa` | Successful v2 handshakes in which both endpoints proved their registered ML-DSA identity. This is a subset of the hybrid handshakes. |
| `consensus/hotstuff/view_changes/timeout`, `consensus/hotstuff/{high_qc/invalid,decide_qc/invalid,vote/invalid,prepare/invalid_leader}`, `chain/validation/signature/invalid` | Pacemaker view changes triggered by timeouts and rejected HotStuff proofs or imported block signatures. |
| `consensus/hotstuff/pq_vote/{sent,valid,invalid}` | Optional ML-DSA-44 Prepare votes sent, accepted into a leader's vote collection, or rejected by its PQ check. |
| `evm/precompile/mldsa44/{calls,valid,invalid_signature,malformed_input,out_of_gas,gas}` | Node-local precompile calls by outcome and cumulative gas charged by the verifier's own schedule. Calls include block execution, replay and RPC simulation. The gas counter excludes calldata, gas burned on exceptional halts beyond the verifier charge, and calls that fail the precompile gas check. |

Example scripts to run cypher quickly
---
You can copy the `./build/bin/cypher` to the [cypher-bin](https://github.com/cypherium/cypher-bin.git) repo's corresponding directory such as `linux or darwin`
