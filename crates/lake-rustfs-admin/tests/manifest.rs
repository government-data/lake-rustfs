//! The module's `module.yaml`, parsed by quality-sdk's `module-manifest`:
//! the manifest an installation's agent reads from the package.

use module_manifest::{Manifest, Strategy};

fn manifest() -> Manifest {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../module.yaml");
    let text = std::fs::read_to_string(path).unwrap();
    Manifest::parse(&text).unwrap()
}

#[test]
fn module_yaml_is_a_valid_manifest() {
    let m = manifest();
    assert_eq!(m.name, "lake-rustfs");
    assert!(m.requires.capabilities.is_empty());
}

#[test]
fn it_provides_the_lake_with_lake_admin_1() {
    let m = manifest();
    let lake = &m.provides.capabilities;
    assert_eq!(lake.len(), 1);
    assert_eq!((lake[0].name.as_str(), lake[0].version), ("lake", 1));
    for protocol in ["s3", "iceberg-rest", "sts", "mtls-gate", "lake-admin/1"] {
        assert!(
            lake[0].protocols.iter().any(|p| p == protocol),
            "{protocol}"
        );
    }
}

#[test]
fn its_files_on_a_lake_machine_belong_to_uid_10001() {
    let m = manifest();
    assert_eq!(m.secrets.uid, 10001);
}

#[test]
fn the_console_s_client_secret_is_made_once_and_handed_to_each_lake_role() {
    let m = manifest();
    let made: Vec<_> = m.secrets.generate.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(made, ["rustfs-oidc-client-secret"]);
    assert!(
        !m.secrets.generate[0].critical,
        "registered again, it is replaced"
    );
    for r in &m.topology.as_ref().unwrap().roles {
        let names: Vec<_> = r.secrets.iter().map(|s| s.name()).collect();
        assert_eq!(names, ["rustfs-oidc-client-secret"], "{}", r.name);
    }
}

#[test]
fn rustfs_data_is_critical() {
    let m = manifest();
    let critical = m.data.critical();
    assert_eq!(critical.volumes.len(), 1);
    assert_eq!(critical.volumes[0].service, "rustfs");
    assert_eq!(m.health.services, ["rustfs", "gate", "admin"]);
}

#[test]
fn rustfs_data_is_backed_up_by_the_replica_not_copied() {
    let m = manifest();
    let replicated: Vec<_> = m.data.replicated().map(|v| v.name.as_str()).collect();
    assert_eq!(replicated, ["rustfs-data"]);
    assert!(m.data.dumped().volumes.is_empty());
}

#[test]
fn the_lake_and_its_replica_each_run_rustfs_its_gate_and_the_adapter() {
    let m = manifest();
    let roles = &m.topology.as_ref().unwrap().roles;
    let names: Vec<&str> = roles.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(names, ["lake", "lake-replica"]);
    for r in roles {
        assert_eq!(r.services, ["rustfs", "gate", "admin"], "{}", r.name);
        assert_eq!(r.strategy, Strategy::All, "{}", r.name);
    }
}

#[test]
fn the_adapter_is_on_the_machines_one_port() {
    let m = manifest();
    let props = &m.provides.capabilities[0].properties;
    assert_eq!(props["lake-admin-port"], 443);
}
