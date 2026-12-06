//! N2 — Tier 1 (eBPF cgroup/connect4+6) overlay for the shield-proxy data
//! plane.
//!
//! The daemon loads `agentum-ebpf.o`, excludes its own service cgroup (so the
//! daemon and shield-proxy's upstream connects are never redirected), pins the
//! original-destination maps where shield-proxy can open them, and attaches
//! `agentum_connect4` / `agentum_connect6` at the cgroup-v2 ROOT. Every other
//! process — root included, which Tier 2's `meta skuid != 0` scope cannot
//! cover — then has its outbound TCP/443 `connect()` rewritten to the proxy.
//!
//! The Tier 2 netfilter rules intercept.sh installs stay underneath: they no
//! longer match an eBPF-rewritten connect (its destination is already
//! 127.0.0.1:7073), still drop UDP/443, and are the fallback when this attach
//! fails.
//!
//! Lifetime: the cgroup links belong to the returned [`Tier1Guard`]. aya
//! attaches through `bpf_link`, so the redirect disappears when the guard is
//! dropped AND when the daemon process dies — traffic is never left pointing
//! at a proxy that no longer exists.

use std::path::{Path, PathBuf};

/// Where the original-destination maps are pinned for shield-proxy.
pub const PIN_DIR: &str = "/sys/fs/bpf/agentum";

/// Object search order (first readable wins).
fn object_candidates() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Ok(p) = std::env::var("AGENTUM_EBPF_OBJ") {
        if !p.trim().is_empty() {
            v.push(PathBuf::from(p));
        }
    }
    if let Some(dir) = std::env::current_exe()
        .ok()
        .and_then(|e| e.parent().map(Path::to_path_buf))
    {
        v.push(dir.join("../lib/agentum/agentum-ebpf.o"));
    }
    v.push(PathBuf::from("/usr/local/lib/agentum/agentum-ebpf.o"));
    v.push(PathBuf::from("/usr/lib/agentum/agentum-ebpf.o"));
    v
}

/// The cgroup-v2 path of this process, from `/proc/self/cgroup` (`0::/x/y`).
fn own_cgroup_rel(proc_self_cgroup: &str) -> Option<String> {
    proc_self_cgroup
        .lines()
        .find_map(|l| l.strip_prefix("0::"))
        .map(|p| p.trim().to_string())
}

#[cfg(target_os = "linux")]
mod imp {
    use super::*;
    use std::os::unix::fs::MetadataExt;

    use aya::maps::Array;
    use aya::programs::{CgroupAttachMode, CgroupSockAddr};
    use aya::Ebpf;

    /// Holds the loaded object; dropping it detaches the cgroup hooks.
    pub struct Tier1Guard {
        _bpf: Ebpf,
        pub object: PathBuf,
        pub excluded_cgroup: String,
    }

    pub fn attach() -> Result<Tier1Guard, String> {
        let (object, bytes) = object_candidates()
            .into_iter()
            .find_map(|p| std::fs::read(&p).ok().map(|b| (p, b)))
            .ok_or_else(|| {
                "agentum-ebpf.o not found (set AGENTUM_EBPF_OBJ or install the release bundle)"
                    .to_string()
            })?;

        // Exclude our own service cgroup (daemon + shield-proxy + children).
        let self_cg = std::fs::read_to_string("/proc/self/cgroup")
            .map_err(|e| format!("read /proc/self/cgroup: {e}"))?;
        let rel = own_cgroup_rel(&self_cg)
            .ok_or("no cgroup-v2 entry in /proc/self/cgroup (cgroup v1 host?)")?;
        if rel == "/" {
            // Excluding the root would exclude everything: refuse rather than
            // attach a no-op (or, worse, one that only skips us by accident).
            return Err("daemon runs in the cgroup root; cannot exclude it safely".into());
        }
        let cg_path = PathBuf::from("/sys/fs/cgroup").join(rel.trim_start_matches('/'));
        let cgroup_id = std::fs::metadata(&cg_path)
            .map_err(|e| format!("stat {}: {e}", cg_path.display()))?
            .ino();

        let mut bpf = Ebpf::load(&bytes).map_err(|e| format!("load {}: {e}", object.display()))?;

        {
            let map = bpf
                .map_mut("EXCLUDE_CGROUP")
                .ok_or("EXCLUDE_CGROUP map missing (stale agentum-ebpf.o?)")?;
            let mut arr: Array<_, u64> =
                Array::try_from(map).map_err(|e| format!("EXCLUDE_CGROUP: {e}"))?;
            arr.set(0, cgroup_id, 0)
                .map_err(|e| format!("write EXCLUDE_CGROUP: {e}"))?;
        }

        std::fs::create_dir_all(PIN_DIR).map_err(|e| format!("mkdir {PIN_DIR}: {e}"))?;
        for name in ["ORIG_DEST", "ORIG_DEST6"] {
            let pin = Path::new(PIN_DIR).join(name);
            // A pin from an earlier run points at a map no program writes
            // any more; replace it with this run's map.
            let _ = std::fs::remove_file(&pin);
            bpf.map_mut(name)
                .ok_or(format!("{name} map missing from agentum-ebpf.o"))?
                .pin(&pin)
                .map_err(|e| format!("pin {}: {e}", pin.display()))?;
        }

        let root = std::fs::File::open("/sys/fs/cgroup")
            .map_err(|e| format!("open /sys/fs/cgroup: {e}"))?;
        for prog_name in ["agentum_connect4", "agentum_connect6"] {
            let prog: &mut CgroupSockAddr = bpf
                .program_mut(prog_name)
                .ok_or(format!("{prog_name} missing from agentum-ebpf.o"))?
                .try_into()
                .map_err(|e| format!("{prog_name}: {e}"))?;
            prog.load()
                .map_err(|e| format!("verify/load {prog_name}: {e:?}"))?;
            // `Single` (flags 0): aya attaches through BPF_LINK_CREATE, which
            // rejects any flag with EINVAL (seen live) — and a bpf_link
            // attach always coexists with other programs' hooks anyway.
            prog.attach(&root, CgroupAttachMode::Single)
                .map_err(|e| format!("attach {prog_name} at cgroup root: {e:?}"))?;
        }

        Ok(Tier1Guard {
            _bpf: bpf,
            object,
            excluded_cgroup: rel,
        })
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use super::*;

    pub struct Tier1Guard {
        pub object: PathBuf,
        pub excluded_cgroup: String,
    }

    pub fn attach() -> Result<Tier1Guard, String> {
        Err("Tier 1 eBPF is Linux-only".into())
    }
}

pub use imp::attach;

/// Remove the pinned maps. Call only AFTER shield-proxy has stopped:
/// connections redirected just before the hooks were detached are still in
/// the proxy's accept queue and need their records (removing the pins at
/// detach time dropped them — seen live as a burst of failed lookups at
/// shutdown). A later attach replaces stale pins anyway.
pub fn remove_pins() {
    for name in ["ORIG_DEST", "ORIG_DEST6"] {
        let _ = std::fs::remove_file(Path::new(PIN_DIR).join(name));
    }
}

#[cfg(test)]
mod tests {
    use super::own_cgroup_rel;

    #[test]
    fn parses_cgroup_v2_entry() {
        assert_eq!(
            own_cgroup_rel("0::/system.slice/agentum-shield.service\n").as_deref(),
            Some("/system.slice/agentum-shield.service")
        );
        assert_eq!(
            own_cgroup_rel("1:name=systemd:/x\n0::/user.slice/u.scope\n").as_deref(),
            Some("/user.slice/u.scope")
        );
        assert_eq!(own_cgroup_rel("2:cpu:/a\n"), None);
    }
}
