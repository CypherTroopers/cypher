// SPDX-License-Identifier: LGPL-3.0-or-later
pragma solidity 0.8.19;

uint256 constant ML_DSA44_PUBLIC_KEY_SIZE = 1312;

/// @notice Holds native funds and authorizes calls with an ML-DSA-44 key.
contract PQWallet {
    bytes10 private constant DOMAIN = "CPH-PQW-v1";
    address private constant VERIFIER = address(0xc0de);

    bytes private key;
    uint256 public nonce;

    constructor(bytes memory publicKey_) payable {
        require(publicKey_.length == ML_DSA44_PUBLIC_KEY_SIZE, "invalid ML-DSA public key length");
        key = publicKey_;
    }

    receive() external payable {}

    function publicKey() external view returns (bytes memory) {
        return key;
    }

    /// @notice Sign the 32-byte result with pure ML-DSA-44 and context "CPH-PQW-v1".
    function executionDigest(uint256 actionNonce, address to, uint256 value, bytes calldata data)
        public view returns (bytes32)
    {
        return keccak256(abi.encodePacked(DOMAIN, block.chainid, address(this), actionNonce, to, value, keccak256(data)));
    }

    /// @notice Executes the authorized call with this wallet's balance.
    /// @dev The transaction sender pays protocol gas and may be any relayer.
    function execute(address to, uint256 value, bytes calldata data, bytes calldata signature)
        external returns (bytes memory)
    {
        require(signature.length == 2420, "invalid ML-DSA signature length");
        // The native verifier has no EVM bytecode at its reserved address.
        require(VERIFIER.code.length == 0, "unexpected verifier bytecode");
        uint256 actionNonce = nonce;
        bytes32 digest = executionDigest(actionNonce, to, value, data);
        (bool verified, bytes memory result) = VERIFIER.staticcall(
            abi.encodePacked(uint8(2), uint8(DOMAIN.length), DOMAIN, key, signature, digest)
        );
        require(verified && result.length == 32 && abi.decode(result, (uint256)) == 1, "invalid ML-DSA signature");

        nonce = actionNonce + 1;
        (bool ok, bytes memory output) = to.call{value: value}(data);
        require(ok, "wallet target call reverted");
        return output;
    }
}

/// @notice Deploys wallets at deterministic CREATE2 addresses.
contract PQWalletFactory {
    event WalletDeployed(address indexed wallet);

    function deploy(bytes calldata publicKey, bytes32 salt) external payable returns (address wallet) {
        wallet = address(new PQWallet{salt: salt, value: msg.value}(publicKey));
        emit WalletDeployed(wallet);
    }

    function computeAddress(bytes calldata publicKey, bytes32 salt) external view returns (address) {
        require(publicKey.length == ML_DSA44_PUBLIC_KEY_SIZE, "invalid ML-DSA public key length");
        bytes32 initCodeHash = keccak256(abi.encodePacked(type(PQWallet).creationCode, abi.encode(publicKey)));
        return address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), address(this), salt, initCodeHash)))));
    }
}
