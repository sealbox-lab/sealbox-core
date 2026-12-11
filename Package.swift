// swift-tools-version: 6.2
import PackageDescription

// Arquivos do libsodium inaplicáveis ao alvo arm64 (os mesmos do build do app).
let clibsodiumExcludes: [String] = [
    "randombytes/internal/randombytes_internal_random.c"
]

let package = Package(
    name: "SealboxCrypto",
    platforms: [
        .iOS(.v26)
    ],
    products: [
        .library(name: "SealboxCrypto", targets: ["SealboxCrypto"]),
        .library(name: "SealboxArgon2id", targets: ["SealboxArgon2id"]),
        .library(name: "SealboxCryptoTestSupport", targets: ["SealboxCryptoTestSupport"])
    ],
    // Zero dependências externas. O libsodium é source C vendorizado (pin em Sources/Clibsodium/VENDORING.md).
    dependencies: [],
    targets: [
        .target(
            name: "Clibsodium",
            exclude: clibsodiumExcludes,
            publicHeadersPath: "include",
            cSettings: [
                .headerSearchPath("include/sodium"),
                .headerSearchPath("internal"),
                .define("HAVE_SAFE_ARC4RANDOM", to: "1")
            ]
        ),
        .target(
            name: "SealboxCrypto",
            dependencies: [],
            resources: [.process("Resources")]
        ),
        .target(
            name: "SealboxArgon2id",
            dependencies: ["SealboxCrypto", "Clibsodium"]
        ),
        .target(
            name: "SealboxCryptoTestSupport",
            dependencies: ["SealboxCrypto"]
        ),
        .testTarget(
            name: "SealboxCryptoTests",
            dependencies: ["SealboxCrypto", "SealboxArgon2id", "SealboxCryptoTestSupport", "Clibsodium"],
            resources: [.process("Resources")]
        ),
        .testTarget(
            name: "SealboxArgon2idTests",
            dependencies: ["SealboxArgon2id", "SealboxCrypto", "SealboxCryptoTestSupport"]
        )
    ]
)
