import envoy
import gleam/list
import gleam/string
import redirect_proxy
import redirect_proxy/app
import redirect_proxy/clients
import redirect_proxy/config
import redirect_proxy/config/loader as config_loader
import redirect_proxy/password
import redirect_proxy/role
import redirect_proxy/rule
import redirect_proxy/scope
import redirect_proxy/users
import simplifile
import support

fn setup() -> #(String, String) {
  let dir = support.temp_dir()
  let config_path = dir <> "/config.toml"
  let assert Ok(Nil) =
    simplifile.write(
      config_path,
      "[storage]\ndata_dir = \"" <> dir <> "/data\"\n",
    )
  #(dir, config_path)
}

pub fn version_and_help_test() {
  let assert Ok(Nil) = redirect_proxy.run(["version"])
  let assert Ok(Nil) = redirect_proxy.run(["help"])
  let assert Error(message) = redirect_proxy.run(["frobnicate"])
  assert string.contains(message, "unknown command")
}

pub fn check_config_test() {
  let #(dir, config_path) = setup()
  let assert Ok(Nil) =
    redirect_proxy.run(["check-config", "--config", config_path])
  let assert Ok(Nil) =
    redirect_proxy.run(["check-config", "--config=" <> config_path])
  let assert Error(_) =
    redirect_proxy.run(["check-config", "--config", dir <> "/missing.toml"])
}

pub fn check_config_unwritable_data_is_a_warning_test() {
  let #(dir, config_path) = setup()
  // A file where the directory should be makes the probe fail. Validation
  // still succeeds and leaves the occupied path alone.
  let assert Ok(Nil) = simplifile.write(dir <> "/data", "untouched")
  assert redirect_proxy.run(["check-config", "--config", config_path])
    == Ok(Nil)
  assert simplifile.read(dir <> "/data") == Ok("untouched")
}

pub fn user_commands_test() {
  let #(dir, config_path) = setup()
  envoy.set("RP_PASSWORD", "cli-password-123")
  let assert Ok(Nil) =
    redirect_proxy.run(["user", "add", "Carol", "--config", config_path])
  let assert Ok(Nil) =
    redirect_proxy.run(["user", "add", "dave", "--config", config_path])
  let assert Error(_) =
    redirect_proxy.run(["user", "add", "carol", "--config", config_path])
  envoy.set("RP_PASSWORD", "another-password-456")
  let assert Ok(Nil) =
    redirect_proxy.run(["user", "passwd", "carol", "--config", config_path])
  let assert Ok(Nil) =
    redirect_proxy.run(["user", "list", "--config", config_path])
  let assert Ok(Nil) =
    redirect_proxy.run(["user", "delete", "dave", "--config", config_path])
  envoy.set("RP_PASSWORD", "short")
  let assert Error(_) =
    redirect_proxy.run(["user", "add", "eve", "--config", config_path])
  envoy.unset("RP_PASSWORD")

  let settings =
    users.Settings(
      path: dir <> "/data/users.json",
      audit_path: dir <> "/data/audit.jsonl",
    )
  let assert Ok(carol) = users.get(settings, "carol")
  assert password.verify("another-password-456", carol.password_hash)
  let assert Error(Nil) = users.get(settings, "dave")
}

/// The server's own file is checked as loading reads it: as JSON only.
pub fn server_rules_are_validated_as_json_test() {
  let #(dir, config_path) = setup()
  let assert Ok(Nil) = simplifile.create_directory_all(dir <> "/data")
  let assert Ok(Nil) =
    simplifile.write(dir <> "/data/redirects.json", "source,target\n/a,/b\n")
  let assert Error(_) =
    redirect_proxy.run(["rules", "validate", "--config", config_path])
}

pub fn rules_commands_test() {
  let #(dir, config_path) = setup()
  let import_file = dir <> "/import.json"
  let assert Ok(Nil) =
    simplifile.write(
      import_file,
      "[{\"source\": \"/a\", \"target\": \"/b\"}, {\"source\": \"/c\", \"target\": \"/d\"}]",
    )
  let assert Ok(Nil) = redirect_proxy.run(["rules", "validate", import_file])
  let assert Ok(Nil) =
    redirect_proxy.run(["rules", "import", import_file, "--config", config_path])
  let assert Ok(Nil) =
    redirect_proxy.run(["rules", "validate", "--config", config_path])
  let assert Ok(Nil) =
    redirect_proxy.run(["rules", "export", "--config", config_path])

  let assert Ok(content) = simplifile.read(dir <> "/data/redirects.json")
  let assert Ok(rules) = rule.file_from_string(content)
  assert list_length(rules) == 2

  let assert Ok(Nil) =
    simplifile.write(
      import_file,
      "[{\"source\": \"/only\", \"target\": \"/one\"}]",
    )
  let assert Ok(Nil) =
    redirect_proxy.run([
      "rules", "import", import_file, "--replace", "--config", config_path,
    ])
  let assert Ok(content) = simplifile.read(dir <> "/data/redirects.json")
  let assert Ok([only]) = rule.file_from_string(content)
  assert only.source == "/only"

  let assert Ok(Nil) = simplifile.write(import_file, "[{\"source\": \"bad\"}]")
  let assert Error(_) = redirect_proxy.run(["rules", "validate", import_file])
  // what an import refuses: a reserved id, a loop, a rule that never applies
  [
    "[{\"id\": \"export\", \"source\": \"/e\", \"target\": \"/f\"}]",
    "[{\"source\": \"/a\", \"target\": \"/b\"}, {\"source\": \"/b\", \"target\": \"/a\"}]",
    "[{\"source\": \"/q?x=1\", \"target\": \"/t\"}]",
  ]
  |> list.each(fn(content) {
    let assert Ok(Nil) = simplifile.write(import_file, content)
    let assert Error(_) = redirect_proxy.run(["rules", "validate", import_file])
  })
  // the ids of the server's current rules are kept, as an import keeps
  // them
  let assert Ok(Nil) =
    simplifile.write(
      dir <> "/data/redirects.json",
      "[{\"id\": \"export\", \"source\": \"/e\", \"target\": \"/f\"}]",
    )
  let assert Ok(Nil) =
    simplifile.write(
      import_file,
      "[{\"id\": \"export\", \"source\": \"/e\", \"target\": \"/f\"}]",
    )
  let assert Ok(Nil) =
    redirect_proxy.run([
      "rules",
      "validate",
      import_file,
      "--config",
      config_path,
    ])
  // current rules that cannot be read are reported, then taken for none
  let assert Ok(Nil) = simplifile.write(dir <> "/data/redirects.json", "[{]")
  let assert Ok(Nil) =
    simplifile.write(import_file, "[{\"source\": \"/z\", \"target\": \"/y\"}]")
  let assert Ok(Nil) =
    redirect_proxy.run([
      "rules",
      "validate",
      import_file,
      "--config",
      config_path,
    ])
  // a configuration given that cannot be read is an error
  let assert Error(_) =
    redirect_proxy.run([
      "rules",
      "validate",
      import_file,
      "--config",
      dir <> "/missing.toml",
    ])
  let _ = config.default()
}

/// `rules import` while another process holds the file lock past the wait:
/// a clear error (exit 1 from `main`) and no change, not a crash.
pub fn rules_import_while_locked_test() {
  let #(dir, config_path) = setup()
  let import_file = dir <> "/import.json"
  let assert Ok(Nil) =
    simplifile.write(import_file, "[{\"source\": \"/a\", \"target\": \"/b\"}]")
  let assert Ok(Nil) = simplifile.create_directory_all(dir <> "/data")
  let lock = dir <> "/data/redirects.json.lock"
  let assert Ok(Nil) = simplifile.write(lock, "12345 server@host\n")
  support.set_tunable("start_lock_timeout", 100)
  let outcome =
    redirect_proxy.run(["rules", "import", import_file, "--config", config_path])
  support.clear_tunable("start_lock_timeout")
  let assert Ok(Nil) = simplifile.delete(lock)
  let assert Error(message) = outcome
  assert string.starts_with(
    message,
    "the rules are busy (another change holds the lock); nothing was changed, retry",
  )
  assert string.contains(message, "12345 server@host")
  let assert Error(_) = simplifile.read(dir <> "/data/redirects.json")
}

/// `rules import` writes the file without a store: it audits the change
/// (and a refused one) and drops the saved hit counts of removed rules.
pub fn rules_import_audits_and_keeps_hits_of_kept_rules_test() {
  let #(dir, config_path) = setup()
  let data = dir <> "/data"
  let assert Ok(Nil) = simplifile.create_directory_all(data)
  let assert Ok(Nil) =
    simplifile.write(
      data <> "/redirects.json",
      "[{\"id\": \"keep\", \"source\": \"/k\", \"target\": \"/t\"},
        {\"id\": \"gone\", \"source\": \"/g\", \"target\": \"/t\"}]",
    )
  let assert Ok(Nil) =
    simplifile.write(
      data <> "/hits.json",
      "{\"version\": 1, \"hits\": {\"keep\": {\"count\": 3, \"last\": 1},
        \"gone\": {\"count\": 5, \"last\": 2}}}",
    )
  let import_file = dir <> "/import.json"
  let assert Ok(Nil) =
    simplifile.write(
      import_file,
      "[{\"id\": \"keep\", \"source\": \"/k\", \"target\": \"/t\"}]",
    )
  let assert Ok(Nil) =
    redirect_proxy.run([
      "rules", "import", import_file, "--replace", "--config", config_path,
    ])
  let assert Ok(hits) = simplifile.read(data <> "/hits.json")
  assert string.contains(hits, "\"keep\"")
  assert !string.contains(hits, "\"gone\"")
  let assert Ok(audit) = simplifile.read(data <> "/audit.jsonl")
  assert string.contains(audit, "\"rules.import.replace\"")

  // a loop is refused, and the refusal audited
  let assert Ok(Nil) =
    simplifile.write(
      import_file,
      "[{\"source\": \"/a\", \"target\": \"/b\"}, {\"source\": \"/b\", \"target\": \"/a\"}]",
    )
  let assert Error(_) =
    redirect_proxy.run(["rules", "import", import_file, "--config", config_path])
  let assert Ok(audit) = simplifile.read(data <> "/audit.jsonl")
  assert string.contains(audit, "\"rules.import.merge_failed\"")
  let assert Ok(content) = simplifile.read(data <> "/redirects.json")
  let assert Ok([kept]) = rule.file_from_string(content)
  assert kept.id == "keep"
}

fn list_length(items: List(a)) -> Int {
  case items {
    [] -> 0
    [_, ..rest] -> 1 + list_length(rest)
  }
}

pub fn client_commands_test() {
  let #(dir, config_path) = setup()
  let assert Ok(Nil) =
    redirect_proxy.run([
      "client", "add", "ci", "--scope", "redirects:read",
      "--scope=redirects:ops", "--config", config_path,
    ])
  let assert Ok(Nil) =
    redirect_proxy.run(["client", "add", "default", "--config", config_path])
  let assert Error(_) =
    redirect_proxy.run([
      "client", "add", "bad", "--scope", "admin", "--config", config_path,
    ])
  let assert Error(_) =
    redirect_proxy.run(["client", "add", "bad", "oops", "--config", config_path])
  let assert Ok(Nil) =
    redirect_proxy.run(["client", "list", "--config", config_path])

  let settings =
    clients.Settings(
      path: dir <> "/data/api_clients.json",
      audit_path: dir <> "/data/audit.jsonl",
    )
  let assert Ok([ci, default]) = clients.list(settings)
  assert ci.scopes == [scope.Read, scope.Ops]
  assert default.scopes == [scope.Write]

  let assert Ok(Nil) =
    redirect_proxy.run([
      "client",
      "rotate",
      ci.client_id,
      "--config",
      config_path,
    ])
  let assert Ok(rotated) = clients.get(settings, ci.client_id)
  assert rotated.secret_hash != ci.secret_hash
  let assert Ok(Nil) =
    redirect_proxy.run([
      "client",
      "delete",
      ci.client_id,
      "--config",
      config_path,
    ])
  let assert Error(_) =
    redirect_proxy.run([
      "client",
      "delete",
      ci.client_id,
      "--config",
      config_path,
    ])
}

pub fn bootstrap_admin_test() {
  let #(_dir, config_path) = setup()
  let assert Ok(cfg) = config_loader.load(config_path)
  let settings = app.users_settings(cfg)
  envoy.set("RP_BOOTSTRAP_ADMIN_USERNAME", "boot")
  envoy.set("RP_BOOTSTRAP_ADMIN_PASSWORD", "bootstrap-password")
  app.bootstrap_admin(cfg)
  assert users.count(settings) == 1
  let assert Ok(user) = users.get(settings, "boot")
  assert password.verify("bootstrap-password", user.password_hash)
  // once an administrator exists, nothing more is created or changed
  envoy.set("RP_BOOTSTRAP_ADMIN_PASSWORD", "another-password")
  app.bootstrap_admin(cfg)
  envoy.unset("RP_BOOTSTRAP_ADMIN_USERNAME")
  envoy.unset("RP_BOOTSTRAP_ADMIN_PASSWORD")
  assert users.count(settings) == 1
  let assert Ok(same) = users.get(settings, "boot")
  assert same.password_hash == user.password_hash
}

pub fn user_role_command_test() {
  let #(dir, config_path) = setup()
  let settings =
    app.users_settings(
      config.Config(
        ..config.default(),
        storage: config.StorageConfig(
          ..config.default().storage,
          data_dir: dir <> "/data",
        ),
      ),
    )
  envoy.set("RP_PASSWORD", "cli-password-123")
  let assert Ok(Nil) =
    redirect_proxy.run([
      "user", "add", "frank", "--role", "viewer", "--config", config_path,
    ])
  envoy.unset("RP_PASSWORD")
  let assert Ok(frank) = users.get(settings, "frank")
  assert frank.role == role.Viewer
  let assert Ok(Nil) =
    redirect_proxy.run([
      "user",
      "role",
      "frank",
      "editor",
      "--config",
      config_path,
    ])
  let assert Ok(frank) = users.get(settings, "frank")
  assert frank.role == role.Editor
  let assert Error(_) =
    redirect_proxy.run([
      "user",
      "role",
      "frank",
      "owner",
      "--config",
      config_path,
    ])
  let assert Error(_) =
    redirect_proxy.run([
      "user",
      "role",
      "nobody",
      "admin",
      "--config",
      config_path,
    ])
  // the last administrator cannot be demoted
  let assert Ok(Nil) =
    redirect_proxy.run([
      "user",
      "role",
      "frank",
      "admin",
      "--config",
      config_path,
    ])
  let assert Error(message) =
    redirect_proxy.run([
      "user",
      "role",
      "frank",
      "viewer",
      "--config",
      config_path,
    ])
  assert string.contains(message, "last administrator")
}
