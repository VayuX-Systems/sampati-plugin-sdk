//! The crate embeds copies of the canonical schemas and the maintainer
//! allowlist under data/ so cargo package builds standalone. In the
//! repository those copies must match the canonical files byte for byte;
//! in a packaged crate the canonical files are absent and this test skips.

use std::path::PathBuf;

fn crate_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

#[test]
fn embedded_copies_match_canonical_source() {
    let pairs = [
        (
            "data/schemas/plugin-manifest.v1.schema.json",
            "schemas/plugin-manifest.v1.schema.json",
        ),
        (
            "data/schemas/evidence-record.v1.schema.json",
            "schemas/evidence-record.v1.schema.json",
        ),
        (
            "data/schemas/control-definition.v1.schema.json",
            "schemas/control-definition.v1.schema.json",
        ),
        (
            "data/schemas/marketplace-listing.v1.schema.json",
            "schemas/marketplace-listing.v1.schema.json",
        ),
        (
            "data/schemas/control-mapping.v1.schema.json",
            "schemas/control-mapping.v1.schema.json",
        ),
        (
            "data/marketplace/maintainers.json",
            "marketplace/maintainers.json",
        ),
    ];
    let root = crate_root();
    let repo_root = root.join("../..");
    for (embedded, canonical) in pairs {
        let canonical_path = repo_root.join(canonical);
        if !canonical_path.exists() {
            // Packaged crate: canonical source is not shipped, nothing to drift from.
            continue;
        }
        let embedded_bytes = std::fs::read(root.join(embedded))
            .unwrap_or_else(|e| panic!("read embedded {embedded}: {e}"));
        let canonical_bytes = std::fs::read(&canonical_path)
            .unwrap_or_else(|e| panic!("read canonical {canonical}: {e}"));
        assert_eq!(
            embedded_bytes, canonical_bytes,
            "embedded copy {embedded} drifted from canonical {canonical}; copy the canonical file over it"
        );
    }
}
