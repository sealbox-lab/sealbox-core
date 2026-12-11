import Testing
import Foundation
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto

/// O compromisso do pareamento remoto (TASK-76, spec v2.6, 76.3.2): `SHA3-256(LP(rótulo) ‖ LP(raiz) ‖ LP(id do convite) ‖ LP(R) ‖ LP(nonce))`
/// e a abertura em tempo constante. O valor de referência é o do oráculo Go (`pairing_sas.json`), nunca digitado aqui.
@Suite("PairingCommitment — o compromisso e a abertura (TASK-76, PR-3)")
struct PairingCommitmentTests {
    private struct Case {
        let root, inviteID, r, nonce, commitment: Data
    }

    private static let cases: [Case] = PairingSASKATTests.vector.commits.map {
        Case(root: VaultCommitVectorTests.hex($0.encodedRoot), inviteID: VaultCommitVectorTests.hex($0.inviteID),
             r: VaultCommitVectorTests.hex($0.r), nonce: VaultCommitVectorTests.hex($0.nonce), commitment: VaultCommitVectorTests.hex($0.commitment))
    }

    /// Troca o 1º byte (um bit) de uma cópia.
    private func flipped(_ data: Data) -> Data {
        var copy = data
        copy[copy.startIndex] ^= 0x01
        return copy
    }

    @Test("PR-3: o compromisso que o Go calculou abre com os quatro campos que o geraram")
    func opensTheCommitmentOfTheOracle() {
        #expect(!Self.cases.isEmpty)
        for c in Self.cases {
            #expect(PairingCommitment.opens(c.commitment, encodedRoot: c.root, inviteID: c.inviteID, r: c.r, nonce: c.nonce))
        }
    }

    @Test("PR-3: trocar a RAIZ (um bit) reprova a abertura — o bug_compromisso_sem_raiz (M3b)")
    func swappedRootFails() {
        for c in Self.cases {
            #expect(!PairingCommitment.opens(c.commitment, encodedRoot: flipped(c.root), inviteID: c.inviteID, r: c.r, nonce: c.nonce))
        }
    }

    @Test("PR-3: trocar o ID do convite reprova a abertura")
    func swappedInviteIDFails() {
        for c in Self.cases {
            #expect(!PairingCommitment.opens(c.commitment, encodedRoot: c.root, inviteID: flipped(c.inviteID), r: c.r, nonce: c.nonce))
        }
    }

    @Test("PR-3: trocar o R reprova a abertura")
    func swappedRFails() {
        for c in Self.cases {
            #expect(!PairingCommitment.opens(c.commitment, encodedRoot: c.root, inviteID: c.inviteID, r: flipped(c.r), nonce: c.nonce))
        }
    }

    @Test("PR-3: trocar o NONCE reprova a abertura (M3: um opens que ignora o nonce)")
    func swappedNonceFails() {
        for c in Self.cases {
            #expect(!PairingCommitment.opens(c.commitment, encodedRoot: c.root, inviteID: c.inviteID, r: c.r, nonce: flipped(c.nonce)))
        }
    }

    @Test("PR-3: um compromisso adulterado, ou de tamanho errado, não abre")
    func tamperedCommitmentFails() {
        for c in Self.cases {
            #expect(!PairingCommitment.opens(flipped(c.commitment), encodedRoot: c.root, inviteID: c.inviteID, r: c.r, nonce: c.nonce))
            #expect(!PairingCommitment.opens(c.commitment.dropLast(), encodedRoot: c.root, inviteID: c.inviteID, r: c.r, nonce: c.nonce))
            #expect(!PairingCommitment.opens(c.commitment + Data([0]), encodedRoot: c.root, inviteID: c.inviteID, r: c.r, nonce: c.nonce))
        }
    }

    @Test("fail-closed: R fora de 9 bytes e nonce fora de 16 não abrem, mesmo que o par tenha sido o comprometido")
    func wrongSizedOpeningFieldsAreRefused() {
        // o compromisso é feito sobre um R de 10 bytes e um nonce de 17: a fórmula aceita qualquer comprimento (o LP), a abertura não
        let c = Self.cases[0]
        let longR = c.r + Data([0x07]), longNonce = c.nonce + Data([0x07])
        let committed = PairingCommitment.digest(encodedRoot: c.root, inviteID: c.inviteID, r: longR, nonce: c.nonce)
        #expect(!PairingCommitment.opens(committed, encodedRoot: c.root, inviteID: c.inviteID, r: longR, nonce: c.nonce))
        let committedNonce = PairingCommitment.digest(encodedRoot: c.root, inviteID: c.inviteID, r: c.r, nonce: longNonce)
        #expect(!PairingCommitment.opens(committedNonce, encodedRoot: c.root, inviteID: c.inviteID, r: c.r, nonce: longNonce))
    }

    @Test("make(secret:) dá o mesmo compromisso que o digest dos campos, e o do segredo gerado abre")
    func makeMatchesTheDigestAndOpens() throws {
        let root = Data(repeating: 0x42, count: 40), id = Data(repeating: 0x17, count: 16)
        let secret = try PairingSecret.generate()
        let c = PairingCommitment.make(encodedRoot: root, inviteID: id, secret: secret)
        #expect(c.count == 32)
        #expect(c == PairingCommitment.digest(encodedRoot: root, inviteID: id, r: secret.r, nonce: secret.nonce))
        #expect(PairingCommitment.opens(c, encodedRoot: root, inviteID: id, r: secret.r, nonce: secret.nonce))
    }
}
