// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.25;

import "utils/Test.sol";

contract FrameTxTest is Test {
    address internal constant READER = address(0xF8141);
    address internal constant SENDER = address(0x1001);
    address internal constant CHANGED_ACCOUNT = address(0x2002);
    address internal constant EMITTER = address(0x4004);
    address internal constant GAS_PAYER = address(0x5005);

    bytes32 internal constant SIG_HASH = bytes32(uint256(0xA002));
    bytes32 internal constant CODE_HASH_BEFORE = bytes32(uint256(0xA006));
    bytes32 internal constant CODE_HASH_AFTER = bytes32(uint256(0xA007));
    bytes32 internal constant TOPIC_0 = bytes32(uint256(0xA008));
    bytes32 internal constant TOPIC_1 = bytes32(uint256(0xA009));

    function testSetFrameTxMapsHegotaContext() public {
        vm.setFrameTx(_frameTx());

        assertEq(uint256(_txparam(0x01)), 17);
        assertEq(address(uint160(uint256(_txparam(0x02)))), SENDER);
        assertEq(uint256(_txparam(0x03)), 21);
        assertEq(uint256(_txparam(0x04)), 22);
        assertEq(uint256(_txparam(0x07)), 2);
        assertEq(_txparam(0x08), SIG_HASH);
        assertEq(uint256(_txparam(0x09)), 1);
        assertEq(uint256(_txparam(0x0A)), 0);
        assertEq(uint256(_txparam(0x0B)), 2);
        assertEq(uint256(_txparam(0x0C)), 41);

        assertEq(_signatureData(1, 1, 4), hex"bbcc0000");

        assertEq(uint256(_txtrace(0x00, 0)), 1);
        assertEq(address(uint160(uint256(_txtrace(0x04, 0)))), CHANGED_ACCOUNT);
        assertEq(uint256(_txtrace(0x05, 0)), 41);
        assertEq(uint256(_txtrace(0x06, 0)), 42);

        assertEq(uint256(_txtrace(0x01, 0)), 1);
        assertEq(address(uint160(uint256(_txtrace(0x07, 0)))), CHANGED_ACCOUNT);
        assertEq(uint256(_txtrace(0x08, 0)), 44);
        assertEq(uint256(_txtrace(0x09, 0)), 45);
        assertEq(uint256(_txtrace(0x0A, 0)), 43);

        assertEq(uint256(_txtrace(0x02, 0)), 1);
        assertEq(address(uint160(uint256(_txtrace(0x0B, 0)))), CHANGED_ACCOUNT);
        assertEq(_txtrace(0x0C, 0), CODE_HASH_BEFORE);
        assertEq(_txtrace(0x0D, 0), CODE_HASH_AFTER);

        assertEq(uint256(_txtrace(0x03, 0)), 1);
        assertEq(address(uint160(uint256(_txtrace(0x0E, 0)))), CHANGED_ACCOUNT);
        assertEq(uint256(_txtrace(0x0F, 0)), 5);
        assertEq(uint256(_txtrace(0x10, 0)), 6);

        assertEq(uint256(_txtrace(0x11, 0)), 1);
        assertEq(address(uint160(uint256(_txtrace(0x12, 0)))), EMITTER);
        assertEq(uint256(_txtrace(0x13, 0)), 2);
        assertEq(_txtrace(0x14, 0), TOPIC_0);
        assertEq(_txtrace(0x15, 0), TOPIC_1);
        assertEq(uint256(_txtrace(0x18, 0)), 4);
        assertEq(uint256(_txtrace(0x19, 0)), 46);
        assertEq(address(uint160(uint256(_txtrace(0x1A, 0)))), GAS_PAYER);
        assertEq(_eventData(0, 1, 2), hex"bbcc");

        vm.clearFrameTx();
        vm.etch(READER, abi.encodePacked(hex"60", bytes1(0x01), hex"b05f5260205ff3"));
        (bool success,) = READER.staticcall("");
        assertTrue(!success);
    }

    function _frameTx() internal pure returns (Vm.FrameTx memory frameTx) {
        frameTx.sender = SENDER;
        frameTx.nonce = 17;
        frameTx.stateGasLeft = 41;
        frameTx.sigHash = SIG_HASH;
        frameTx.maxPriorityFeePerGas = 21;
        frameTx.maxFee = 22;
        frameTx.gasPrice = 23;
        frameTx.blobCount = 2;
        frameTx.frameIndex = 0;
        frameTx.approvableScopes = 3;

        frameTx.frames = new Vm.FrameTxFrame[](1);
        frameTx.frames[0].mode = 3;
        frameTx.frames[0].target = address(0x6006);
        frameTx.frames[0].gasLimit = 100_000;

        frameTx.signatures = new Vm.FrameTxSignature[](2);
        frameTx.signatures[0].scheme = 1;
        frameTx.signatures[0].signer = address(0x7007);
        frameTx.signatures[1].scheme = 0;
        frameTx.signatures[1].signature = hex"aabbcc";

        frameTx.trace.balanceDiffs = new Vm.FrameTxBalanceDiff[](1);
        frameTx.trace.balanceDiffs[0] =
            Vm.FrameTxBalanceDiff({account: CHANGED_ACCOUNT, balanceBefore: 41, balanceAfter: 42});
        frameTx.trace.storageDiffs = new Vm.FrameTxStorageDiff[](1);
        frameTx.trace.storageDiffs[0] =
            Vm.FrameTxStorageDiff({account: CHANGED_ACCOUNT, key: 43, valueBefore: 44, valueAfter: 45});
        frameTx.trace.codeDiffs = new Vm.FrameTxCodeDiff[](1);
        frameTx.trace.codeDiffs[0] = Vm.FrameTxCodeDiff({
            account: CHANGED_ACCOUNT, codeHashBefore: CODE_HASH_BEFORE, codeHashAfter: CODE_HASH_AFTER
        });
        frameTx.trace.nonceDiffs = new Vm.FrameTxNonceDiff[](1);
        frameTx.trace.nonceDiffs[0] = Vm.FrameTxNonceDiff({account: CHANGED_ACCOUNT, nonceBefore: 5, nonceAfter: 6});
        frameTx.trace.events = new Vm.FrameTxEvent[](1);
        frameTx.trace.events[0].emitter = EMITTER;
        frameTx.trace.events[0].topics = new bytes32[](2);
        frameTx.trace.events[0].topics[0] = TOPIC_0;
        frameTx.trace.events[0].topics[1] = TOPIC_1;
        frameTx.trace.events[0].data = hex"aabbccdd";
        frameTx.trace.gasPreCharge = 46;
        frameTx.trace.gasPayer = GAS_PAYER;
    }

    function _txparam(uint8 param) internal returns (bytes32) {
        return _runWord(abi.encodePacked(hex"60", bytes1(param), hex"b05f5260205ff3"));
    }

    function _signatureData(uint8 index, uint8 offset, uint8 length) internal returns (bytes memory) {
        bytes memory code = abi.encodePacked(
            hex"60",
            bytes1(index),
            hex"60",
            bytes1(length),
            hex"60",
            bytes1(offset),
            hex"6000b560",
            bytes1(length),
            hex"6000f3"
        );
        return _run(code);
    }

    /// TXTRACE (0xb6) takes `param` from the top of the stack and `in2` below it.
    function _txtrace(uint8 param, uint8 index) internal returns (bytes32) {
        return _runWord(abi.encodePacked(hex"60", bytes1(index), hex"60", bytes1(param), hex"b65f5260205ff3"));
    }

    function _eventData(uint8 index, uint8 offset, uint8 length) internal returns (bytes memory) {
        bytes memory code = abi.encodePacked(
            hex"60",
            bytes1(length),
            hex"60",
            bytes1(offset),
            hex"600060",
            bytes1(index),
            hex"b760",
            bytes1(length),
            hex"6000f3"
        );
        return _run(code);
    }

    function _runWord(bytes memory code) internal returns (bytes32) {
        return abi.decode(_run(code), (bytes32));
    }

    function _run(bytes memory code) internal returns (bytes memory result) {
        vm.etch(READER, code);
        bool success;
        (success, result) = READER.staticcall("");
        assertTrue(success);
    }
}
