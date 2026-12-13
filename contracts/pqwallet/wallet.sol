※DRAFT※

// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

// A relayer pays gas. The relayer cannot change any signed action. The
// public key stays off storage and is checked against its immutable hash.
contract PQWallet {
    address constant VERIFIER = address(0xc0de);
    bytes32 constant DOMAIN = keccak256("Cypherium/PQWallet/ML-DSA-44/v1");
    bytes32 public immutable keyHash;
    uint256 public nonce;

    constructor(bytes32 owner) {
        require(owner != bytes32(0));
        keyHash = owner;
    }

    receive() external payable {}

    function digest(uint256 sequence, address target, uint256 value, bytes calldata data, uint256 deadline)
        public view returns (bytes32)
    {
        return keccak256(abi.encode(DOMAIN, block.chainid, address(this), keyHash,
                                    sequence, target, value, keccak256(data), deadline));
    }

    function execute(address target, uint256 value, bytes calldata data, uint256 deadline,
                     bytes calldata publicKey, bytes calldata signature) external returns (bytes memory) {
        require(target != address(0) && block.timestamp <= deadline, "invalid action");
        require(publicKey.length == 1312 && signature.length == 2420 &&
                keccak256(publicKey) == keyHash, "invalid key or signature size");
        bytes32 action = digest(nonce, target, value, data, deadline);
        (bool ok, bytes memory answer) = VERIFIER.staticcall(abi.encodePacked(action, publicKey, signature));
        require(ok && answer.length == 32 && abi.decode(answer, (bool)), "invalid ML-DSA signature");
        ++nonce;
        (bool success, bytes memory output) = target.call{value: value}(data);
        if (!success) {
            assembly ("memory-safe") { revert(add(output, 32), mload(output)) }
        }
        return output;
    }
}

contract PQWalletFactory {
    // Consensus reads these two mappings at slots 0 and 1. Never reorder.
    mapping(address => bytes32) public pqOwner;
    mapping(address => uint256) public activeAt;
    event MigrationCommitted(address indexed account, bytes32 keyHash, uint256 activeAt);

    function migrationDigest(address account, bytes32 keyHash) public view returns (bytes32) {
        return keccak256(abi.encode(keccak256("Colossus-X/PQMigration/v1"),
                                    block.chainid, address(this), account, keyHash));
    }

    // One-way commitment from a direct, undelegated account plus proof of
    // control of the new key. No custody, balance transfer or admin override.
    function commitMigration(bytes calldata publicKey, bytes calldata proof) external {
        require(msg.sender == tx.origin && msg.sender.code.length == 0, "direct account only");
        require(pqOwner[msg.sender] == bytes32(0), "already committed");
        require(publicKey.length == 1312 && proof.length == 2420, "bad length");
        (bool open, bytes memory result) = address(0xc0df).staticcall("");
        require(open && result.length == 32, "migration closed");
        uint256 delay = abi.decode(result, (uint256));
        require(delay > 0 && block.number + delay <= type(uint64).max, "invalid delay");
        bytes32 owner = keccak256(publicKey);
        (bool ok, bytes memory answer) = address(0xc0de).staticcall(
            abi.encodePacked(migrationDigest(msg.sender, owner), publicKey, proof));
        require(ok && answer.length == 32 && abi.decode(answer, (bool)), "invalid migration proof");
        pqOwner[msg.sender] = owner;
        activeAt[msg.sender] = block.number + delay;
        emit MigrationCommitted(msg.sender, owner, block.number + delay);
    }

    event Created(address indexed wallet, bytes32 indexed keyHash, bytes32 salt);

    function deploy(bytes32 keyHash, bytes32 salt) external returns (address wallet) {
        wallet = address(new PQWallet{salt: salt}(keyHash));
        emit Created(wallet, keyHash, salt);
    }

    function predict(bytes32 keyHash, bytes32 salt) external view returns (address) {
        bytes32 initHash = keccak256(abi.encodePacked(type(PQWallet).creationCode, abi.encode(keyHash)));
        return address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), address(this), salt, initHash)))));
    }
}
