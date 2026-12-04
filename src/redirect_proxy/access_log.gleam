//// Access (traffic) logs of the redirect, admin and API listeners.
////
//// Each request process renders its own line and sends it to the writer of
//// its output (stdout, stderr or a file: `redirect_proxy_access_writer`),
//// which batches the writes. Writers never block request processes: under
//// extreme overload they drop lines instead.

import gleam/bytes_tree
import gleam/http
import gleam/http/request.{type Request}
import gleam/http/response.{type Response}
import gleam/list
import gleam/option.{type Option}
import gleam/result
import gleam/string
import mist
import redirect_proxy/access_log_format.{type Format} as fmt
import redirect_proxy/cidr.{type Cidrs}
import redirect_proxy/config.{type AccessLogConfig}
import redirect_proxy/ffi/access as access_ffi
import redirect_proxy/ffi/system as system_ffi
import redirect_proxy/listener.{
  type Listener, AdminListener, ApiListener, RedirectListener,
}
import redirect_proxy/metrics

pub type Settings {
  Settings(
    listener: Listener,
    format: Format,
    log_query: Bool,
    anonymize_ip: Bool,
    /// `access_log.trusted_proxies`, parsed.
    trusted_proxies: Cidrs,
    /// Address headers logged by `format` whose addresses are truncated
    /// (empty when addresses are not truncated, or none is logged).
    anonymized_headers: List(String),
  )
}

/// Request-time settings of each listener (`None`: not logged).
pub type Loggers {
  Loggers(
    redirect: Option(Settings),
    admin: Option(Settings),
    api: Option(Settings),
  )
}

pub fn settings(
  cfg: AccessLogConfig,
  listener: Listener,
) -> Result(Settings, String) {
  use format <- result.try(fmt.parse(
    config.access_log_format(cfg, listener),
    cfg.escape,
  ))
  Ok(
    Settings(
      listener:,
      format:,
      log_query: cfg.log_query,
      anonymize_ip: cfg.anonymize_ip == "truncate",
      trusted_proxies: cidr.compile(cfg.trusted_proxies),
      anonymized_headers: case cfg.anonymize_ip {
        "truncate" -> fmt.logged_address_headers(format)
        _ -> []
      },
    ),
  )
}

/// Starts one writer process per distinct output of the enabled listeners
/// and returns their request-time settings. Replaces the writers of an
/// earlier start once the new ones run.
pub fn start(cfg: AccessLogConfig) -> Result(Loggers, String) {
  let enabled = list.filter(listener.all, config.access_log_enabled(cfg, _))
  let groups =
    list.fold(enabled, [], fn(groups, l) {
      let output = config.access_log_output(cfg, l)
      case list.key_find(groups, output) {
        Ok(ls) -> list.key_set(groups, output, list.append(ls, [l]))
        Error(Nil) -> list.append(groups, [#(output, [l])])
      }
    })
  use Nil <- result.try(access_ffi.access_log_start(
    groups,
    cfg.max_bytes,
    cfg.max_files,
    cfg.compress,
  ))
  let get = fn(l) {
    case list.contains(enabled, l) {
      False -> Ok(option.None)
      True -> settings(cfg, l) |> result.map(option.Some)
    }
  }
  use redirect <- result.try(get(RedirectListener))
  use admin <- result.try(get(AdminListener))
  use api <- result.try(get(ApiListener))
  Ok(Loggers(redirect:, admin:, api:))
}

/// Writes the lines waiting in the writers and stops them.
pub fn stop() -> Nil {
  access_ffi.access_log_stop()
}

/// Wraps a listener's handler so that each request is timed (request
/// duration metric) and logged. `choose` tells the listener a request belongs
/// to and its log settings (the admin listener also serves the API when they
/// share a port).
pub fn wrap(
  handle: fn(Request(mist.Connection)) -> Response(mist.ResponseData),
  choose: fn(Request(mist.Connection)) -> #(Listener, Option(Settings)),
) -> fn(Request(mist.Connection)) -> Response(mist.ResponseData) {
  fn(req: Request(mist.Connection)) {
    // mist takes HTTP/2 requests, but wisp reads bodies with `mist.stream`,
    // which only reads HTTP/1 ones: the request would crash unanswered (the
    // client left to time out, nothing logged)
    let http2 = access_ffi.http2_request(req.body)
    let req = case http2 {
      True -> http2_target(req)
      False -> req
    }
    let #(listener, settings) = choose(req)
    let time_us = system_ffi.now_micros()
    let started = system_ffi.monotonic_micros()
    let resp = case http2 {
      True -> http2_refused()
      False -> handle(req)
    }
    let duration_us = system_ffi.monotonic_micros() - started
    metrics.observe(listener, duration_us)
    case settings {
      option.None -> Nil
      option.Some(settings) -> {
        let peer =
          mist.get_connection_info(req.body)
          |> result.map(fn(info) { info.ip_address })
        record(
          settings,
          req,
          peer,
          resp,
          body_size(resp.body),
          "",
          time_us,
          duration_us,
        )
      }
    }
    resp
  }
}

/// The answer to an HTTP/2 request: 505 HTTP Version Not Supported, for
/// the client to try again over HTTP/1.1.
fn http2_refused() -> Response(mist.ResponseData) {
  response.new(505)
  |> response.set_header("content-type", "text/plain; charset=utf-8")
  |> response.set_body(
    mist.Bytes(bytes_tree.from_string(
      "HTTP/2 is not supported on this listener: use HTTP/1.1.\n",
    )),
  )
}

/// mist keeps an HTTP/2 request's pseudo-headers as headers (`:method`,
/// `:path`, `:authority`), its method left GET and its path empty: the
/// request as it is routed to a listener and logged.
fn http2_target(req: Request(a)) -> Request(a) {
  let req = case
    access_ffi.header(req.headers, ":method") |> result.try(http.parse_method)
  {
    Ok(method) -> request.Request(..req, method:)
    Error(Nil) -> req
  }
  let req = case access_ffi.header(req.headers, ":path") {
    Ok(target) ->
      case string.split_once(target, "?") {
        Ok(#(path, query)) ->
          request.Request(..req, path:, query: option.Some(query))
        Error(Nil) -> request.Request(..req, path: target, query: option.None)
      }
    Error(Nil) -> req
  }
  case access_ffi.header(req.headers, "host") {
    Ok(_) -> req
    Error(Nil) ->
      case access_ffi.header(req.headers, ":authority") {
        Ok(authority) -> request.set_header(req, "host", authority)
        Error(Nil) -> req
      }
  }
}

/// Whether a request to the admin listener is an API call.
pub fn is_api_path(path: String) -> Bool {
  path == "/api"
  || path == "/oauth"
  || string.starts_with(path, "/api/")
  || string.starts_with(path, "/oauth/")
}

/// Logs one served request: `peer` is the address of the connection,
/// `bytes` the size of the response body, `time_us` when the request arrived
/// (`system_ffi.now_micros()`) and `duration_us` how long it took.
pub fn record(
  settings: Settings,
  req: Request(body),
  peer: Result(mist.IpAddress, Nil),
  resp: Response(response_body),
  bytes: Int,
  rule_id: String,
  time_us: Int,
  duration_us: Int,
) -> Nil {
  let client = case peer {
    Ok(ip) ->
      case cidr.contains_peer(settings.trusted_proxies, ip) {
        // the peer is the client: anonymise its address without formatting it
        False if settings.anonymize_ip -> access_ffi.anonymize_peer(ip)
        False -> access_ffi.peer_to_string(ip)
        True ->
          fmt.forwarded_client_ip(
            access_ffi.peer_to_string(ip),
            req.headers,
            settings.trusted_proxies,
          )
          |> anonymize(settings, _)
      }
    Error(Nil) -> client_ip(settings, "", req.headers)
  }
  let entry =
    fmt.Entry(
      listener: listener.name(settings.listener),
      client_ip: client,
      method: http.method_to_string(req.method),
      // header names are lower case (`request.get_header` lower-cases the
      // name it is given on every call)
      host: access_ffi.header(req.headers, "host") |> result.unwrap(req.host),
      path: req.path,
      query: option.unwrap(req.query, ""),
      protocol: access_ffi.protocol(),
      status: resp.status,
      bytes: case req.method {
        http.Head -> 0
        _ -> bytes
      },
      headers: case settings.anonymized_headers {
        [] -> req.headers
        names ->
          list.map(req.headers, fn(h) {
            case list.contains(names, h.0) {
              True -> #(h.0, fmt.anonymize_header(h.1))
              False -> h
            }
          })
      },
      location: access_ffi.header(resp.headers, "location") |> result.unwrap(""),
      rule_id:,
      time_us:,
      duration_us:,
    )
  fmt.render_tree(settings.format, settings.log_query, entry)
  |> access_ffi.access_log_emit(settings.listener, _)
}

fn body_size(body: mist.ResponseData) -> Int {
  case body {
    mist.Bytes(tree) -> bytes_tree.byte_size(tree)
    mist.File(length:, ..) -> length
    mist.Chunked | mist.Websocket | mist.ServerSentEvents -> 0
  }
}

/// Resolves the client address as configured (trusted proxies, anonymisation).
pub fn client_ip(
  settings: Settings,
  peer: String,
  headers: List(#(String, String)),
) -> String {
  fmt.client_ip(peer, headers, settings.trusted_proxies)
  |> anonymize(settings, _)
}

fn anonymize(settings: Settings, ip: String) -> String {
  case settings.anonymize_ip {
    True -> fmt.anonymize(ip)
    False -> ip
  }
}
