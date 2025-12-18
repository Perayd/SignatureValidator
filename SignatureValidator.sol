// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract SignatureValidator {
    function getMessageHash(string memory message)
        public
        pure
        returns (bytes32)
    {
        return keccak256(abi.encodePacked(message));
    }

    function getEthSignedMessageHash(bytes32 messageHash)
        public
        pure
        returns (bytes32)
    {
        return keccak256(
            abi.encodePacked("\x19Ethereum Signed Message:\n32", messageHash)
        );
    }

    function recoverSigner(
        bytes32 ethSignedMessageHash,
        bytes memory signature
    )
        public
        pure
        returns (address)
    {
        (bytes32 r, bytes32 s, uint8 v) = splitSignature(signature);
        return ecrecover(ethSignedMessageHash, v, r, s);
    }

    function verify(
        address signer,
        string memory message,
        bytes memory signature
    )
        public
        pure
        returns (bool)
    {
        bytes32 messageHash = getMessageHash(message);
        bytes32 ethHash = getEthSignedMessageHash(messageHash);
        return recoverSigner(ethHash, signature) == signer;
    }

    function splitSignature(bytes memory sig)
        internal
        pure
        returns (bytes32 r, bytes32 s, uint8 v)
    {
        require(sig.length == 65, "Invalid signature length");

        assembly {
            r := mload(add(sig, 32))
            s := mload(add(sig, 64))
            v := byte(0, mload(add(sig, 96)))
        }
    }
}
