//// Command line entry point.

import envoy
import gleam/dict
import gleam/erlang/process
import gleam/int
import gleam/io
import gleam/list
import gleam/result
import gleam/string
import redirect_proxy/app
import redirect_proxy/audit
import redirect_proxy/clients
import redirect_proxy/config.{type Config}
import redirect_proxy/config/file as config_file
import redirect_proxy/config/loader as config_loader
import redirect_proxy/config/validate as config_validate
import redirect_proxy/ffi/file as file_ffi
import redirect_proxy/ffi/system as system_ffi
import redirect_proxy/field_error
import redirect_proxy/log
import redirect_proxy/password
import redirect_proxy/role
import redirect_proxy/rule
import redirect_proxy/rule_csv
import redirect_proxy/scope
import redirect_proxy/store
import redirect_proxy/store/rule_change
import redirect_proxy/store/rules/imports
import redirect_proxy/store/rules/listing
import redirect_proxy/store/rules/validate
import redirect_proxy/users
import simplifile

// x-release-please-start-version
/// Updated automatically by release-please.
pub const version = "0.8.2"

// x-release-please-end

const usage =
  "redirect-proxy - high performance HTTP redirect server

Usage:
  redirect-proxy [serve] [--config FILE]   Start the redirect and admin listeners
  redirect-proxy check-config [--config FILE]
  redirect-proxy user add <username> [--role ROLE] [--config FILE]
  redirect-proxy user role <username> <ROLE> [--config FILE]
  redirect-proxy user passwd <username> [--config FILE]
  redirect-proxy user delete <username> [--config FILE]
  redirect-proxy user list [--config FILE]
  redirect-proxy client add <name> [--scope SCOPE]... [--config FILE]
  redirect-proxy client list|rotate <client_id>|delete <client_id> [--config FILE]
  redirect-proxy rules validate [FILE] [--config FILE]
  redirect-proxy rules export [--config FILE]
  redirect-proxy rules import <FILE> [--replace] [--config FILE]
  redirect-proxy version
  redirect-proxy help

The configuration file defaults to $RP_CONFIG, else to
/etc/redirect-proxy/config.toml when it exists. Every setting can be
overridden with RP_* environment variables, see
https://janalis.github.io/redirect-proxy/guide/configuration
Passwords for `user add`/`user passwd` are read from $RP_PASSWORD or
prompted for.
Roles: viewer, editor, admin (default for `user add`).
API client scopes: redirects:read, redirects:write (default), redirects:ops,
audit:read.
"

pub fn main() -> Nil {
  // until the configuration is loaded (`serve` applies its [log] section)
  let level = envoy.get("RP_LOG_LEVEL") |> result.unwrap("info")
  let format = envoy.get("RP_LOG_FORMAT") |> result.unwrap("text")
  log.configure_with(string.lowercase(level), string.lowercase(format))
  case run(system_ffi.plain_arguments()) {
    Ok(Nil) -> Nil
    Error(message) -> {
      io.println_error("error: " <> message)
      system_ffi.halt(1)
    }
  }
}

/// Executes a command line. Exposed for tests.
pub fn run(args: List(String)) -> Result(Nil, String) {
  let #(config_path, args) = extract_option(args, "--config")
  let config_path =
    result.lazy_or(config_path, fn() { envoy.get("RP_CONFIG") })
    |> result.lazy_unwrap(default_config_path)
  case args {
    [] | ["serve"] -> serve(config_path)
    ["check-config"] -> check_config(config_path)
    ["user", "add", username] -> user_add(config_path, username, "admin")
    ["user", "add", username, "--role", r]
    | ["user", "add", "--role", r, username] ->
      user_add(config_path, username, r)
    ["user", "role", username, r] -> user_role(config_path, username, r)
    ["user", "passwd", username] -> user_passwd(config_path, username)
    ["user", "delete", username] -> user_delete(config_path, username)
    ["user", "list"] -> user_list(config_path)
    ["client", "add", name, ..flags] -> client_add(config_path, name, flags)
    ["client", "list"] -> client_list(config_path)
    ["client", "rotate", client_id] -> client_rotate(config_path, client_id)
    ["client", "delete", client_id] -> client_delete(config_path, client_id)
    ["rules", "validate"] -> rules_validate(config_path, "")
    ["rules", "validate", file] -> rules_validate(config_path, file)
    ["rules", "export"] -> rules_export(config_path)
    ["rules", "import", file] ->
      rules_import(config_path, file, rule_change.Merge)
    ["rules", "import", file, "--replace"]
    | ["rules", "import", "--replace", file] ->
      rules_import(config_path, file, rule_change.Replace)
    ["version"] | ["--version"] | ["-v"] -> {
      io.println("redirect-proxy " <> version)
      Ok(Nil)
    }
    ["help"] | ["--help"] | ["-h"] -> {
      io.print(usage)
      Ok(Nil)
    }
    _ -> Error("unknown command: " <> string.join(args, " ") <> "\n\n" <> usage)
  }
}

fn extract_option(
  args: List(String),
  name: String,
) -> #(Result(String, Nil), List(String)) {
  case args {
    [] -> #(Error(Nil), [])
    [flag, value, ..rest] if flag == name -> #(Ok(value), rest)
    [first, ..rest] ->
      case string.split_once(first, "=") {
        Ok(#(flag, value)) if flag == name -> #(Ok(value), rest)
        _ -> {
          let #(found, remaining) = extract_option(rest, name)
          #(found, [first, ..remaining])
        }
      }
  }
}

/// Without `--config` nor `RP_CONFIG`: the file the packages install, when
/// there is one (`sudo` drops `RP_CONFIG`: a command run with it would
/// otherwise change `./data` instead of the server's data), else the
/// defaults.
fn default_config_path() -> String {
  case simplifile.is_file(system_config) {
    Ok(True) -> system_config
    _ -> ""
  }
}

const system_config = "/etc/redirect-proxy/config.toml"

/// `load`, for commands that change the data: says which data directory
/// they change, and warns when root changes a directory owned by another
/// user (the files it creates would belong to root, and the service could
/// not read them).
fn load_for_change(config_path: String) -> Result(Config, String) {
  use cfg <- result.map(load(config_path))
  io.println_error("data directory: " <> cfg.storage.data_dir)
  case file_ffi.data_dir_owner_mismatch(cfg.storage.data_dir) {
    Ok(owner) ->
      io.println_error(
        "warning: running as root in a data directory owned by "
        <> owner
        <> ": files created now will belong to root; run as that user (sudo -u "
        <> owner
        <> " ...)",
      )
    Error(Nil) -> Nil
  }
  cfg
}

/// The configuration, applied to what every command shares: commands that
/// change users or clients write audit entries, and must rotate the log as
/// the server does.
fn load(config_path: String) -> Result(Config, String) {
  use cfg <- result.map(config_loader.load(config_path))
  audit.configure(cfg.storage.audit_max_bytes, cfg.storage.audit_files)
  cfg
}

fn serve(config_path: String) -> Result(Nil, String) {
  use cfg <- result.try(load(config_path))
  log.configure_with(cfg.log.level, cfg.log.format)
  log.info("starting redirect-proxy " <> version)
  use running <- result.try(app.start(cfg))
  log.info(
    "ready: redirects on port "
    <> int.to_string(running.redirect_port)
    <> case cfg.admin.enabled {
      True -> ", admin on port " <> int.to_string(running.admin_port)
      False -> ", admin disabled"
    }
    <> case cfg.api.enabled, config.api_dedicated(cfg) {
      False, _ -> ", API disabled"
      True, True -> ", API on port " <> int.to_string(running.api_port)
      True, False -> ", API on the admin listener"
    },
  )
  // the Benchmark workflow's scheduler profile (RP_BENCH_MSACC), off
  // otherwise
  bench_msacc()
  process.sleep_forever()
  Ok(Nil)
}

@external(erlang, "redirect_proxy_msacc", "start")
fn bench_msacc() -> Nil

fn check_config(config_path: String) -> Result(Nil, String) {
  use cfg <- result.try(load(config_path))
  io.println("configuration OK")
  let toml = config_file.read_toml(config_path) |> result.unwrap(dict.new())
  let writable = case data_dir_writable(cfg.storage.data_dir) {
    Ok(Nil) -> []
    Error(reason) -> [reason]
  }
  list.append(config_validate.warnings(toml, cfg), writable)
  |> list.each(fn(w) { io.println("  warning: " <> w) })
  io.println("  data directory: " <> cfg.storage.data_dir)
  io.println(
    "  redirect listener: "
    <> cfg.server.listen
    <> ":"
    <> int.to_string(cfg.server.port),
  )
  io.println(case cfg.admin.enabled {
    True ->
      "  admin listener: "
      <> cfg.admin.listen
      <> ":"
      <> int.to_string(cfg.admin.port)
    False -> "  admin listener: disabled"
  })
  io.println(case cfg.api.enabled, config.api_dedicated(cfg) {
    False, _ -> "  API: disabled"
    True, True ->
      "  API listener: "
      <> config.api_listen(cfg)
      <> ":"
      <> int.to_string(config.api_port(cfg))
    True, False -> "  API: served by the admin listener (same port)"
  })
  let methods =
    [
      #(cfg.local_auth.enabled, "local"),
      #(cfg.oidc.enabled, "oidc"),
      #(cfg.header_auth.enabled, "header"),
    ]
    |> list.filter(fn(m) { m.0 })
    |> list.map(fn(m) { m.1 })
  io.println("  authentication: " <> string.join(methods, ", "))
  Ok(Nil)
}

fn data_dir_writable(dir: String) -> Result(Nil, String) {
  let probe = dir <> "/.check-config-" <> int.to_string(system_ffi.now_millis())
  let written =
    simplifile.create_directory_all(dir)
    |> result.map_error(simplifile.describe_error)
    |> result.try(fn(_) { file_ffi.probe_writable_file(probe) })
  written
  |> result.map_error(fn(reason) {
    "the data directory " <> dir <> " is not writable: " <> reason
  })
}

// --- users ------------------------------------------------------------------

fn read_new_password() -> Result(String, String) {
  case envoy.get("RP_PASSWORD") {
    Ok(pass) -> password.validate_strength(pass) |> result.replace(pass)
    Error(Nil) -> {
      use first <- result.try(
        system_ffi.read_password("New password: ")
        |> result.replace_error("cannot read password"),
      )
      use Nil <- result.try(password.validate_strength(first))
      use second <- result.try(
        system_ffi.read_password("Repeat password: ")
        |> result.replace_error("cannot read password"),
      )
      case first == second {
        True -> Ok(first)
        False -> Error("passwords do not match")
      }
    }
  }
}

fn parse_role(value: String) -> Result(role.Role, String) {
  role.from_string(string.lowercase(value))
  |> result.replace_error("role must be viewer, editor or admin")
}

fn user_add(
  config_path: String,
  username: String,
  role_name: String,
) -> Result(Nil, String) {
  use cfg <- result.try(load_for_change(config_path))
  use Nil <- result.try(users.validate_username(users.normalise(username)))
  use new_role <- result.try(parse_role(role_name))
  use pass <- result.try(read_new_password())
  use user <- result.try(users.create_with_role(
    app.users_settings(cfg),
    username,
    password.hash(pass),
    new_role,
    "cli",
  ))
  io.println(
    "user " <> user.username <> " created (" <> role.to_string(user.role) <> ")",
  )
  Ok(Nil)
}

fn user_role(
  config_path: String,
  username: String,
  role_name: String,
) -> Result(Nil, String) {
  use cfg <- result.try(load_for_change(config_path))
  use new_role <- result.try(parse_role(role_name))
  use Nil <- result.try(users.set_role(
    app.users_settings(cfg),
    username,
    new_role,
    "cli",
  ))
  io.println(
    "role of "
    <> users.normalise(username)
    <> " set to "
    <> role.to_string(new_role),
  )
  Ok(Nil)
}

fn user_passwd(config_path: String, username: String) -> Result(Nil, String) {
  use cfg <- result.try(load_for_change(config_path))
  use pass <- result.try(read_new_password())
  use Nil <- result.try(users.set_password(
    app.users_settings(cfg),
    username,
    password.hash(pass),
    "cli",
  ))
  io.println("password of " <> users.normalise(username) <> " changed")
  Ok(Nil)
}

fn user_delete(config_path: String, username: String) -> Result(Nil, String) {
  use cfg <- result.try(load_for_change(config_path))
  use Nil <- result.try(users.delete(app.users_settings(cfg), username, "cli"))
  io.println("user " <> users.normalise(username) <> " deleted")
  Ok(Nil)
}

fn user_list(config_path: String) -> Result(Nil, String) {
  use cfg <- result.try(load(config_path))
  use all <- result.try(users.list(app.users_settings(cfg)))
  list.each(all, fn(u) {
    io.println(
      u.username <> "\t" <> role.to_string(u.role) <> "\t" <> u.created_at,
    )
  })
  Ok(Nil)
}

// --- API clients ------------------------------------------------------------

fn client_add(
  config_path: String,
  name: String,
  flags: List(String),
) -> Result(Nil, String) {
  use cfg <- result.try(load_for_change(config_path))
  use names <- result.try(scope_flags(flags, []))
  use scopes <- result.try(case names {
    [] -> Ok([scope.Write])
    _ ->
      list.try_map(names, fn(n) {
        scope.from_string(n) |> result.replace_error("unknown scope: " <> n)
      })
  })
  use #(client, secret) <- result.try(clients.create(
    app.clients_settings(cfg),
    name,
    scopes,
    "cli",
  ))
  io.println("client_id:     " <> client.client_id)
  io.println("client_secret: " <> secret)
  io.println("scopes:        " <> scope.join(client.scopes))
  io.println("The secret is shown only once; store it now.")
  Ok(Nil)
}

fn scope_flags(
  flags: List(String),
  acc: List(String),
) -> Result(List(String), String) {
  case flags {
    [] -> Ok(list.reverse(acc))
    ["--scope", value, ..rest] -> scope_flags(rest, [value, ..acc])
    ["--scope=" <> value, ..rest] -> scope_flags(rest, [value, ..acc])
    [other, ..] -> Error("unexpected argument: " <> other)
  }
}

fn client_list(config_path: String) -> Result(Nil, String) {
  use cfg <- result.try(load(config_path))
  use all <- result.try(clients.list(app.clients_settings(cfg)))
  list.each(all, fn(c) {
    io.println(
      c.client_id
      <> "\t"
      <> c.name
      <> "\t"
      <> scope.join(c.scopes)
      <> "\tlast used: "
      <> case c.last_used_at {
        "" -> "never"
        at -> at
      },
    )
  })
  Ok(Nil)
}

fn client_rotate(
  config_path: String,
  client_id: String,
) -> Result(Nil, String) {
  use cfg <- result.try(load_for_change(config_path))
  use secret <- result.try(clients.rotate(
    app.clients_settings(cfg),
    client_id,
    "cli",
  ))
  io.println("client_secret: " <> secret)
  io.println("Access tokens issued with the previous secret are revoked.")
  Ok(Nil)
}

fn client_delete(
  config_path: String,
  client_id: String,
) -> Result(Nil, String) {
  use cfg <- result.try(load_for_change(config_path))
  use Nil <- result.try(clients.delete(
    app.clients_settings(cfg),
    client_id,
    "cli",
  ))
  io.println("API client " <> client_id <> " deleted")
  Ok(Nil)
}

// --- rules ------------------------------------------------------------------

/// Validates the rules file of the server, as loading does, or a file to
/// import, as `rules import` does (but for the conflicts with the current
/// rules a merge may have).
fn rules_validate(config_path: String, file: String) -> Result(Nil, String) {
  use path <- result.try(case file {
    "" -> load(config_path) |> result.map(config.rules_path)
    f -> Ok(f)
  })
  use content <- result.try(
    simplifile.read(path)
    |> result.map_error(fn(e) {
      "cannot read " <> path <> ": " <> simplifile.describe_error(e)
    }),
  )
  use rules <- result.try(case file {
    // the server's file: loading reads JSON only
    "" ->
      rule.file_from_string(content)
      |> result.map_error(fn(e) { path <> ": " <> e })
    _ ->
      rule_csv.parse_import(content) |> result.map_error(string.join(_, "\n"))
  })
  use valid <- result.try(
    case file {
      "" -> validate.validate_all(rules)
      _ -> {
        // the server it is for (its configuration, or the defaults when
        // none is given or installed): its trailing slash setting, and its
        // current rules, whose ids are kept (none before its first start)
        use cfg <- result.try(
          load(config_path)
          |> result.map_error(fn(e) { [field_error.general(e)] }),
        )
        let path = config.rules_path(cfg)
        // the file checked does not depend on them: without them (a CI
        // job that cannot read the server's file), only the ids an import
        // keeps and the rules it leaves alone are checked too
        let without = fn(problem) {
          io.println_error(
            "warning: " <> problem <> "; checking against no current rules",
          )
          []
        }
        let current = case simplifile.read(path) {
          Error(simplifile.Enoent) -> []
          Error(e) ->
            without(
              "cannot read the current rules, "
              <> path
              <> ": "
              <> simplifile.describe_error(e),
            )
          Ok(content) ->
            case rule.file_from_string(content) {
              Ok(rules) -> rules
              Error(e) ->
                without("the current rules, " <> path <> ", are invalid: " <> e)
            }
        }
        imports.check_import(rules, current, config.ignore_trailing_slash(cfg))
      }
    }
    |> result.map_error(fn(errors) {
      string.join(field_error.to_strings(errors), "\n")
    }),
  )
  io.println(
    path <> ": " <> int.to_string(list.length(valid)) <> " valid rule(s)",
  )
  Ok(Nil)
}

fn rules_export(config_path: String) -> Result(Nil, String) {
  use cfg <- result.try(load(config_path))
  use content <- result.try(
    simplifile.read(config.rules_path(cfg))
    |> result.map_error(simplifile.describe_error),
  )
  use rules <- result.try(rule.file_from_string(content))
  io.println(listing.export(rules))
  Ok(Nil)
}

const store_busy =
  "the rules are busy (another change holds the lock); nothing was changed, retry"

/// Why an import was refused. The file lock that another process (a
/// server making a change, another command) holds past the wait says the
/// command made no change and can be retried.
fn describe_import_error(error: rule_change.ChangeError) -> String {
  case error {
    rule_change.Busy(reason) -> store_busy <> "\n" <> reason
    rule_change.Storage(reason) -> reason
    rule_change.Invalid(errors) ->
      string.join(field_error.to_strings(errors), "\n")
    // an import names no one rule, and expects no version
    rule_change.NotFound
    | rule_change.AlreadyExists
    | rule_change.Conflict(_)
    | rule_change.Stale(_) ->
      "the rules were changed meanwhile; nothing was changed, retry"
  }
}

fn rules_import(
  config_path: String,
  file: String,
  mode: rule_change.ImportMode,
) -> Result(Nil, String) {
  use cfg <- result.try(load_for_change(config_path))
  use content <- result.try(
    simplifile.read(file)
    |> result.map_error(fn(e) {
      "cannot read " <> file <> ": " <> simplifile.describe_error(e)
    }),
  )
  use incoming <- result.try(
    rule_csv.parse_import(content) |> result.map_error(string.join(_, "\n")),
  )
  use Nil <- result.try(
    simplifile.create_directory_all(cfg.storage.data_dir)
    |> result.map_error(simplifile.describe_error),
  )
  use count <- result.try(
    store.import_into_file(app.store_settings(cfg), incoming, mode, by: "cli")
    |> result.map_error(describe_import_error),
  )
  io.println(
    int.to_string(count)
    <> " rule(s) imported into "
    <> config.rules_path(cfg)
    <> ". Send SIGHUP to a running server (or use \"Reload from disk\") to apply.",
  )
  Ok(Nil)
}
