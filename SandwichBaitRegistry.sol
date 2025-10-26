// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

import "@openzeppelin/contracts/access/Ownable.sol";
import "@openzeppelin/contracts/security/Pausable.sol";
import "@openzeppelin/contracts/utils/cryptography/draft-EIP712.sol";
import "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";

contract SandwichBaitRegistry is Ownable, Pausable, EIP712 {
    using ECDSA for bytes32;

    event ReportSubmitted(bytes32 indexed txHash, address indexed reporter, address indexed target, uint8 severity, uint256 expiresAt, bytes32 reasonHash);
    event ReportRevoked(bytes32 indexed txHash, address indexed revoker);
    event SenderFlagged(address indexed sender, address indexed reporter, uint8 severity, uint256 expiresAt, bytes32 reasonHash);
    event SenderUnflagged(address indexed sender, address indexed revoker);
    event OperatorAdded(address indexed operator);
    event OperatorRemoved(address indexed operator);
    event PauseToggled(bool paused);

    struct Report {
        address reporter;
        address target;
        uint8 severity;
        uint256 reportedAt;
        uint256 expiresAt;
        bytes32 reasonHash;
        bool active;
    }

    mapping(bytes32 => Report) private reports;
    mapping(address => Report) private senderReports;
    mapping(address => bool) public isOperator;
    bytes32 private constant REPORT_TYPEHASH = keccak256("ReportMsg(bytes32 txHash,address target,uint8 severity,uint256 expiresAt,bytes32 reasonHash,uint256 nonce)");
    mapping(address => uint256) public nonces;

    constructor(string memory domainName, string memory domainVersion) EIP712(domainName, domainVersion) {}

    modifier onlyOperatorOrOwner() {
        require(isOperator[msg.sender] || owner() == msg.sender, "Not operator or owner");
        _;
    }

    function addOperator(address op) external onlyOwner {
        require(op != address(0), "zero operator");
        isOperator[op] = true;
        emit OperatorAdded(op);
    }

    function removeOperator(address op) external onlyOwner {
        require(isOperator[op], "not operator");
        isOperator[op] = false;
        emit OperatorRemoved(op);
    }

    function submitReport(bytes32 txHash, address target, uint8 severity, uint256 expiresAt, bytes32 reasonHash) external whenNotPaused onlyOperatorOrOwner {
        require(txHash != bytes32(0), "invalid txHash");
        require(severity > 0, "severity > 0");
        reports[txHash] = Report({ reporter: msg.sender, target: target, severity: severity, reportedAt: block.timestamp, expiresAt: expiresAt, reasonHash: reasonHash, active: true });
        emit ReportSubmitted(txHash, msg.sender, target, severity, expiresAt, reasonHash);
    }

    function submitReportWithSig(bytes32 txHash, address target, uint8 severity, uint256 expiresAt, bytes32 reasonHash, uint256 signerNonce, bytes calldata signature) external whenNotPaused {
        require(txHash != bytes32(0), "invalid txHash");
        require(severity > 0, "severity > 0");
        bytes32 structHash = keccak256(abi.encode(REPORT_TYPEHASH, txHash, target, severity, expiresAt, reasonHash, signerNonce));
        bytes32 digest = _hashTypedDataV4(structHash);
        address signer = ECDSA.recover(digest, signature);
        require(signer != address(0), "invalid-sig");
        require(isOperator[signer] || owner() == signer, "signer-not-operator");
        require(nonces[signer] == signerNonce, "bad-nonce");
        nonces[signer] = signerNonce + 1;
        reports[txHash] = Report({ reporter: signer, target: target, severity: severity, reportedAt: block.timestamp, expiresAt: expiresAt, reasonHash: reasonHash, active: true });
        emit ReportSubmitted(txHash, signer, target, severity, expiresAt, reasonHash);
    }

    function flagSender(address sender, uint8 severity, uint256 expiresAt, bytes32 reasonHash) external whenNotPaused onlyOperatorOrOwner {
        require(sender != address(0), "zero sender");
        require(severity > 0, "severity > 0");
        senderReports[sender] = Report({ reporter: msg.sender, target: sender, severity: severity, reportedAt: block.timestamp, expiresAt: expiresAt, reasonHash: reasonHash, active: true });
        emit SenderFlagged(sender, msg.sender, severity, expiresAt, reasonHash);
    }

    function revokeReport(bytes32 txHash) external whenNotPaused onlyOperatorOrOwner {
        require(reports[txHash].active, "not-active-report");
        delete reports[txHash];
        emit ReportRevoked(txHash, msg.sender);
    }

    function unflagSender(address sender) external whenNotPaused onlyOperatorOrOwner {
        require(senderReports[sender].active, "not-active-sender");
        delete senderReports[sender];
        emit SenderUnflagged(sender, msg.sender);
    }

    function isFlagged(bytes32 txHash) public view returns (bool) {
        Report memory r = reports[txHash];
        return r.active && !_isExpired(r);
    }

    function isSenderFlagged(address sender) public view returns (bool) {
        Report memory r = senderReports[sender];
        return r.active && !_isExpired(r);
    }

    function togglePause() external onlyOwner {
        if (paused()) {
            _unpause();
            emit PauseToggled(false);
        } else {
            _pause();
            emit PauseToggled(true);
        }
    }

    function _isExpired(Report memory r) internal view returns (bool) {
        if (!r.active) return true;
        if (r.expiresAt == 0) return false;
        return block.timestamp > r.expiresAt;
    }
}
