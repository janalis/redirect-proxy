//// Compiled, immutable rule set optimised for the request hot path.
////
//// Resolution order for a request `(host, path)`:
////
//// 1. rules attached to the request host, then
//// 2. rules attached to the wildcard host `*`.
////
//// Within a host: exact rules (O(1) dictionary lookup) win over prefix rules
//// (longest prefix first, then priority) which win over regex rules
//// (priority order, then insertion order). The first match wins.
////
//// Prefix rules, and regex rules starting with a literal (`^/old/(.*)`), are
//// indexed by that literal: the request path is cut to the byte length of
//// the literals and looked up in a dictionary, along a tree of such lengths
//// (`Index`), so that a lookup costs a few dictionary accesses instead of
//// one comparison (or one regex run) per rule. The candidates found carry
//// their rank in the resolution order above, so the result is the same as
//// trying every rule in that order. Targets are parsed once, when the
//// matcher is built (`template.compile_template`).
////
//// The matcher also holds the hit count and the time of the last hit of
//// every rule (`record_hit`): a lock-free `counters` array, carried over to
//// the next matcher by rule id (`carry_hits`) and kept across restarts by
//// the store (`hit_records`, `seed_hits`).
////
//// Entries keep only what a redirect needs of their rule (`Redirect`): the
//// matcher is copied whole each time it is published, and every rule is
//// held by the store already (`store.all`), where the URL testers and the
//// loop checks find the rest of it by id.

import gleam/dict.{type Dict}
import gleam/int
import gleam/list
import gleam/option
import gleam/order
import gleam/result
import gleam/string
import gleam/uri
import redirect_proxy/ffi/ets as ets_ffi
import redirect_proxy/ffi/regex as regex_ffi
import redirect_proxy/ffi/system as system_ffi
import redirect_proxy/ffi/text as text_ffi
import redirect_proxy/rule.{type Rule, Exact, Prefix, Regex}
import redirect_proxy/rule/template

pub opaque type Matcher {
  Matcher(
    hosts: Dict(String, HostRules),
    size: Int,
    /// Whether some rule has a `*.domain` host: lookups then also try the
    /// parent domains of the request host.
    wildcards: Bool,
    /// Whether every rule is for any host (`*`): lookups then skip the
    /// request host's.
    any_host_only: Bool,
    /// Enabled rules by kind: exact, prefix, regex.
    kinds: #(Int, Int, Int),
    /// Rule id to its slot, for every rule (disabled ones too, so that their
    /// count survives being disabled then enabled again). Slot `n` uses
    /// `hits` indexes `2n - 1` (count) and `2n` (last hit, in seconds).
    slots: Dict(String, Int),
    hits: ets_ffi.Counters,
    /// The version of the rule set it was built from, once published
    /// (`with_version`): "" until then.
    version: String,
  )
}

type HostRules {
  HostRules(
    /// Exact rules with query conditions, keyed by their source (lower-cased
    /// when case-insensitive).
    exact_query: Dict(String, QueryGroup),
    /// Whether some exact rule with query conditions is case-insensitive:
    /// otherwise the path is not lower-cased to look them up.
    exact_query_ci: Bool,
    /// Exact rules, as the match they give (their location is their
    /// target, as a header value: computed once).
    exact: Dict(String, Match),
    exact_ci: Dict(String, Match),
    /// Case-sensitive prefix rules, keyed by their source.
    prefix: Index(PrefixRule),
    /// Case-insensitive prefix rules, keyed by their lower-cased source and
    /// looked up with the lower-cased path.
    prefix_ci: Index(PrefixRule),
    /// Regex rules anchored on a literal prefix, keyed by that literal.
    regex: Index(RegexRule),
    /// The other regex rules, in rank order.
    regex_unindexed: List(RegexRule),
  )
}

/// Entries keyed by a literal prefix of the path; entries sharing a key are
/// in rank order. A lookup cuts the path to each key length and looks the
/// cut up, so a `Leaf` costs one lookup per distinct length. With more
/// lengths than `leaf_lengths`, a `Node` keeps the keys of its shortest
/// length, and the longer keys in one child index per first `length`
/// bytes: a lookup only follows the child of the path's own first bytes,
/// so it costs a few lookups however many lengths there are.
type Index(a) {
  Leaf(lengths: List(Int), entries: Dict(String, List(a)))
  Node(
    length: Int,
    entries: Dict(String, List(a)),
    children: Dict(String, Index(a)),
  )
}

const leaf_lengths = 4

type QueryRule {
  QueryRule(
    match: Match,
    case_insensitive: Bool,
    priority: Int,
    conditions: List(#(String, String)),
    file_rank: Int,
  )
}

/// The query rules of one path, most conditions first, then priority, then
/// file order. A rule can only match a request that has its first
/// condition, so they are indexed by it: a request only tries the rules of
/// its own parameters. `always` holds the rules without a condition that
/// parses (they match any query).
type QueryGroup {
  QueryGroup(
    always: List(#(Int, QueryRule)),
    by_first: Dict(#(String, String), List(#(Int, QueryRule))),
  )
}

type PrefixRule {
  PrefixRule(
    rank: Int,
    redirect: Redirect,
    /// Normalised (`text_ffi.normalise_path`).
    source: String,
    case_insensitive: Bool,
    whole_segments: Bool,
    priority: Int,
    template: template.Template,
    guard: template.TargetGuard,
  )
}

type RegexRule {
  RegexRule(
    rank: Int,
    redirect: Redirect,
    regex: regex_ffi.CompiledRegex,
    template: template.Template,
    guard: template.TargetGuard,
  )
}

/// What a redirect needs of the rule that matched. `slot`: the rule's hit
/// slot (`record_match`). The whole rule is the store's, by `id`
/// (`rule_of`).
pub type Redirect {
  Redirect(id: String, status: Int, preserve_query: Bool, slot: Int)
}

pub type Match {
  /// `location`: a header value already (`text_ffi.header_value`).
  Match(redirect: Redirect, location: String)
}

/// The rule of a match, among `rules` (those the matcher was built from):
/// an error when it is not among them (rules read after a change that
/// removed it).
pub fn rule_of(m: Match, rules: List(Rule)) -> Result(Rule, Nil) {
  list.find(rules, fn(r) { r.id == m.redirect.id })
}

pub fn empty() -> Matcher {
  Matcher(
    hosts: dict.new(),
    size: 0,
    wildcards: False,
    any_host_only: True,
    kinds: #(0, 0, 0),
    slots: dict.new(),
    hits: new_hits(0),
    version: "",
  )
}

/// `matcher`, built from the rules of `version` (the store's version of
/// the rule set): readers can then tell which rules it was built from.
pub fn with_version(matcher: Matcher, version: String) -> Matcher {
  Matcher(..matcher, version:)
}

/// The version given by `with_version`.
pub fn version(matcher: Matcher) -> String {
  matcher.version
}

fn new_hits(rules: Int) -> ets_ffi.Counters {
  ets_ffi.counter_new(int.max(2 * rules, 2))
}

fn count_index(slot: Int) -> Int {
  2 * slot - 1
}

fn last_index(slot: Int) -> Int {
  2 * slot
}

/// Enabled rules by kind: exact, prefix, regex.
pub fn kinds(matcher: Matcher) -> #(Int, Int, Int) {
  matcher.kinds
}

/// Number of enabled rules in the matcher.
pub fn size(matcher: Matcher) -> Int {
  matcher.size
}

/// Builds a matcher. Disabled rules, and rules outside their
/// `starts_at`/`expires_at` window now, are skipped. Rules are expected to
/// have gone through `rule.validate`; a regex that fails to compile is
/// skipped.
pub fn build(rules: List(Rule)) -> Matcher {
  build_at(rules, system_ffi.now_seconds())
}

/// The matcher `build` gives at `now` (seconds): the rules active then.
pub fn build_at(rules: List(Rule), now: Int) -> Matcher {
  let enabled = list.filter(rules, rule.is_active(_, now))
  let #(slots, count) =
    list.fold(rules, #(dict.new(), 0), fn(acc, r) {
      let #(slots, count) = acc
      case dict.has_key(slots, r.id) {
        True -> acc
        False -> #(dict.insert(slots, r.id, count + 1), count + 1)
      }
    })
  // like request hosts, rule hosts are matched without port or trailing dot
  let grouped = list.group(enabled, fn(r) { normalise_request_host(r.host) })
  let hosts =
    dict.map_values(grouped, fn(_host, rules) {
      // list.group prepends, restore the original order for stable sorting
      build_host(list.reverse(rules), slots)
    })
  Matcher(
    hosts:,
    size: list.length(enabled),
    wildcards: dict.keys(hosts) |> list.any(string.starts_with(_, "*.")),
    any_host_only: list.all(dict.keys(hosts), fn(host) { host == "*" }),
    kinds: list.fold(enabled, #(0, 0, 0), fn(acc, r) {
      case r.kind {
        Exact -> #(acc.0 + 1, acc.1, acc.2)
        Prefix -> #(acc.0, acc.1 + 1, acc.2)
        Regex -> #(acc.0, acc.1, acc.2 + 1)
      }
    }),
    slots:,
    hits: new_hits(count),
    version: "",
  )
}

/// Counts a hit of a rule. Lock-free: concurrent request processes do not
/// contend even on the same rule. The last hit time is only written when
/// its second changes: a `put` writes the copy of every scheduler, which
/// requests on other schedulers hitting the same rule would contend for.
pub fn record_hit(matcher: Matcher, rule_id: String) -> Nil {
  case dict.get(matcher.slots, rule_id) {
    Ok(slot) -> record_slot(matcher, slot)
    Error(Nil) -> Nil
  }
}

/// `record_hit` for the rule of a match `matcher` found: the slot came
/// with the match, the rule id is not looked up again.
pub fn record_match(matcher: Matcher, m: Match) -> Nil {
  record_slot(matcher, m.redirect.slot)
}

fn record_slot(matcher: Matcher, slot: Int) -> Nil {
  ets_ffi.counter_add(matcher.hits, count_index(slot), 1)
  let now = system_ffi.now_seconds()
  case ets_ffi.counter_get(matcher.hits, last_index(slot)) == now {
    True -> Nil
    False -> ets_ffi.counter_put(matcher.hits, last_index(slot), now)
  }
}

/// The slot of a rule of the matcher being built: every rule has one.
fn slot_of(slots: Dict(String, Int), r: Rule) -> Int {
  case dict.get(slots, r.id) {
    Ok(slot) -> slot
    Error(Nil) -> panic as "every rule has a slot"
  }
}

fn redirect_of(slots: Dict(String, Int), r: Rule) -> Redirect {
  Redirect(
    id: r.id,
    status: r.status,
    preserve_query: r.preserve_query,
    slot: slot_of(slots, r),
  )
}

/// The source of an exact or prefix rule as paths are compared: see
/// `text_ffi.normalise_path`.
fn path_source(r: Rule) -> String {
  text_ffi.normalise_path(r.source)
}

/// An exact rule's match: its location is its target.
fn exact_match(slots: Dict(String, Int), r: Rule) -> Match {
  Match(redirect_of(slots, r), text_ffi.header_value(r.target))
}

/// Hits of a rule (kept across restarts by the store).
pub fn hit_count(matcher: Matcher, rule_id: String) -> Int {
  case dict.get(matcher.slots, rule_id) {
    Ok(slot) -> ets_ffi.counter_get(matcher.hits, count_index(slot))
    Error(Nil) -> 0
  }
}

/// When a rule was last hit, in seconds since the epoch (0: never).
pub fn last_hit(matcher: Matcher, rule_id: String) -> Int {
  case dict.get(matcher.slots, rule_id) {
    Ok(slot) -> ets_ffi.counter_get(matcher.hits, last_index(slot))
    Error(Nil) -> 0
  }
}

/// A rule's hits, as saved and restored by the store.
pub type HitRecord {
  HitRecord(rule_id: String, count: Int, last: Int)
}

/// The hits of every rule hit at least once.
pub fn hit_records(matcher: Matcher) -> List(HitRecord) {
  dict.to_list(matcher.slots)
  |> list.filter_map(fn(entry) {
    let #(rule_id, slot) = entry
    case ets_ffi.counter_get(matcher.hits, count_index(slot)) {
      0 -> Error(Nil)
      count ->
        Ok(HitRecord(
          rule_id:,
          count:,
          last: ets_ffi.counter_get(matcher.hits, last_index(slot)),
        ))
    }
  })
}

/// Adds saved hits to the rules of `matcher` with the same id.
pub fn seed_hits(matcher: Matcher, records: List(HitRecord)) -> Nil {
  list.each(records, fn(record) {
    case dict.get(matcher.slots, record.rule_id) {
      Ok(slot) -> add_hits(matcher, slot, record.count, record.last)
      Error(Nil) -> Nil
    }
  })
}

fn add_hits(matcher: Matcher, slot: Int, count: Int, last: Int) -> Nil {
  ets_ffi.counter_add(matcher.hits, count_index(slot), count)
  case last > ets_ffi.counter_get(matcher.hits, last_index(slot)) {
    True -> ets_ffi.counter_put(matcher.hits, last_index(slot), last)
    False -> Nil
  }
}

/// Adds the hits counted by `previous` to the rules of `next` with the same
/// id. Rules that no longer exist are dropped. Hits recorded on `previous`
/// while this runs may be lost.
pub fn carry_hits(next: Matcher, from previous: Matcher) -> Matcher {
  dict.each(next.slots, fn(rule_id, slot) {
    case hit_count(previous, rule_id) {
      0 -> Nil
      count -> add_hits(next, slot, count, last_hit(previous, rule_id))
    }
  })
  next
}

fn build_host(rules: List(Rule), slots: Dict(String, Int)) -> HostRules {
  let #(with_query, rules) =
    list.partition(rules, fn(r) { r.kind == Exact && r.query != "" })
  let exact_query =
    with_query
    |> list.index_map(fn(r, file_rank) {
      let key = case r.case_insensitive {
        True -> string.lowercase(path_source(r))
        False -> path_source(r)
      }
      #(
        key,
        QueryRule(
          match: exact_match(slots, r),
          case_insensitive: r.case_insensitive,
          priority: r.priority,
          conditions: rule.query_conditions(r),
          file_rank:,
        ),
      )
    })
    |> list.sort(fn(a, b) { compare_query_rules(a.1, b.1) })
    |> list.reverse
    |> list.fold(dict.new(), fn(acc, keyed) {
      let #(key, q) = keyed
      dict.upsert(acc, key, fn(group) { [q, ..option.unwrap(group, [])] })
    })
    |> dict.map_values(fn(_, rules) { query_group(rules) })
  let exact =
    rules
    |> list.filter(fn(r) { r.kind == Exact && !r.case_insensitive })
    |> list.fold(dict.new(), fn(acc, r) {
      let key = path_source(r)
      // first rule wins on duplicates
      case dict.has_key(acc, key) {
        True -> acc
        False -> dict.insert(acc, key, exact_match(slots, r))
      }
    })
  let exact_ci =
    rules
    |> list.filter(fn(r) { r.kind == Exact && r.case_insensitive })
    |> list.fold(dict.new(), fn(acc, r) {
      let key = string.lowercase(path_source(r))
      case dict.has_key(acc, key) {
        True -> acc
        False -> dict.insert(acc, key, exact_match(slots, r))
      }
    })
  let prefix =
    rules
    |> list.filter(fn(r) { r.kind == Prefix })
    |> list.index_map(fn(r, rank) {
      PrefixRule(
        rank:,
        redirect: redirect_of(slots, r),
        source: path_source(r),
        case_insensitive: r.case_insensitive,
        whole_segments: r.whole_segments,
        priority: r.priority,
        template: template.compile_template(r.target),
        guard: template.target_guard(r.target),
      )
    })
  let #(prefix_ci, prefix) =
    list.partition(prefix, fn(p) { p.case_insensitive })
  let regex =
    rules
    |> list.filter(fn(r) { r.kind == Regex })
    |> list.sort(fn(a, b) { int.compare(a.priority, b.priority) })
    |> list.filter_map(fn(r) {
      regex_ffi.regex_compile(r.source, r.case_insensitive)
      |> result.map(fn(compiled) { #(r, compiled) })
    })
    |> list.index_map(fn(entry, rank) {
      let #(r, regex) = entry
      #(
        regex_literal(r),
        RegexRule(
          rank:,
          redirect: redirect_of(slots, r),
          regex:,
          template: template.compile_template(r.target),
          guard: template.target_guard(r.target),
        ),
      )
    })
  let #(regex_unindexed, regex) =
    list.partition(regex, fn(keyed) { keyed.0 == "" })
  HostRules(
    exact_query:,
    exact_query_ci: list.any(with_query, fn(r) { r.case_insensitive }),
    exact:,
    exact_ci:,
    prefix: index(list.map(prefix, fn(p) { #(p.source, p) })),
    prefix_ci: index(
      list.map(prefix_ci, fn(p) { #(string.lowercase(p.source), p) }),
    ),
    regex: index(regex),
    regex_unindexed: list.map(regex_unindexed, fn(keyed) { keyed.1 }),
  )
}

/// `path` without its start whose lower-cased form is `lowered_bytes` long
/// (a case-insensitive prefix, indexed lower-cased): lower-casing may change
/// byte lengths outside ASCII, so the path is walked code point by code
/// point, keeping the case of what remains.
fn drop_lowered(path: String, lowered_bytes: Int) -> String {
  drop_codepoints(string.to_utf_codepoints(path), lowered_bytes)
  |> string.from_utf_codepoints
}

fn drop_codepoints(rest: List(UtfCodepoint), bytes: Int) -> List(UtfCodepoint) {
  case rest, bytes > 0 {
    [c, ..tail], True ->
      drop_codepoints(
        tail,
        bytes
          - text_ffi.byte_size(
          string.lowercase(string.from_utf_codepoints([c])),
        ),
      )
    _, _ -> rest
  }
}

/// Indexes entries (given in rank order, with their key).
fn index(entries: List(#(String, a))) -> Index(a) {
  entries
  |> list.reverse
  |> list.fold(dict.new(), fn(acc, keyed) {
    let #(key, entry) = keyed
    // folding the reversed list keeps each group in rank order
    dict.upsert(acc, key, fn(group) { [entry, ..option.unwrap(group, [])] })
  })
  |> dict.to_list
  |> index_tree
}

fn index_tree(groups: List(#(String, List(a)))) -> Index(a) {
  let lengths =
    groups
    |> list.map(fn(group) { text_ffi.byte_size(group.0) })
    |> list.unique
    |> list.sort(fn(a, b) { int.compare(b, a) })
  case list.length(lengths) <= leaf_lengths, list.last(lengths) {
    True, _ | _, Error(Nil) -> Leaf(lengths:, entries: dict.from_list(groups))
    False, Ok(shortest) -> {
      let #(here, longer) =
        list.partition(groups, fn(group) {
          text_ffi.byte_size(group.0) == shortest
        })
      // every child has fewer lengths: the tree ends
      let children =
        longer
        |> list.group(fn(group) { text_ffi.byte_take(group.0, shortest) })
        |> dict.map_values(fn(_, groups) { index_tree(groups) })
      Node(length: shortest, entries: dict.from_list(here), children:)
    }
  }
}

fn is_empty(index: Index(a)) -> Bool {
  case index {
    Leaf(lengths: [], ..) -> True
    _ -> False
  }
}

/// The entries whose key is a prefix of `subject`, in no particular order.
fn candidates(index: Index(a), subject: String) -> List(a) {
  case index {
    Leaf(lengths:, entries:) ->
      leaf_candidates(
        lengths,
        entries,
        subject,
        text_ffi.byte_size(subject),
        [],
      )
    Node(length:, entries:, children:) ->
      case text_ffi.byte_size(subject) < length {
        // every key is at least `length` bytes long
        True -> []
        False -> {
          let head = text_ffi.byte_take(subject, length)
          let deeper = case dict.get(children, head) {
            Ok(child) -> candidates(child, subject)
            Error(Nil) -> []
          }
          case dict.get(entries, head) {
            Ok(found) -> add_candidates(found, deeper)
            Error(Nil) -> deeper
          }
        }
      }
  }
}

/// The entries of a `Leaf` whose key is a prefix of `subject` (`size`
/// bytes long), added to `found`. A loop rather than a fold: no closure
/// call per length, on every request.
fn leaf_candidates(
  lengths: List(Int),
  entries: Dict(String, List(a)),
  subject: String,
  size: Int,
  found: List(a),
) -> List(a) {
  case lengths {
    [] -> found
    [length, ..rest] if length > size ->
      leaf_candidates(rest, entries, subject, size, found)
    [length, ..rest] ->
      case dict.get(entries, text_ffi.byte_take(subject, length)) {
        Ok(group) ->
          leaf_candidates(
            rest,
            entries,
            subject,
            size,
            add_candidates(group, found),
          )
        Error(Nil) -> leaf_candidates(rest, entries, subject, size, found)
      }
  }
}

/// `list.append`, without copying `group` when nothing was found yet (the
/// usual case: one group matches, or none).
fn add_candidates(group: List(a), found: List(a)) -> List(a) {
  case found {
    [] -> group
    _ -> list.append(group, found)
  }
}

/// The literal a regex rule's pattern starts with: a path can only match if
/// it starts with it. "" when the pattern does not start with `^` and a
/// literal, may match elsewhere than at the start (`|`), or ignores case.
fn regex_literal(r: Rule) -> String {
  case r.case_insensitive, string.contains(r.source, "|"), r.source {
    False, False, "^" <> rest ->
      take_literal(string.to_utf_codepoints(rest), [])
    _, _, _ -> ""
  }
}

fn take_literal(rest: List(UtfCodepoint), taken: List(UtfCodepoint)) -> String {
  let done = fn(taken) { taken |> list.reverse |> string.from_utf_codepoints }
  case rest {
    [] -> done(taken)
    [c, ..more] ->
      case string.utf_codepoint_to_int(c) {
        // `?`, `*`, `{`: the previous character is optional
        0x3F | 0x2A | 0x7B ->
          case taken {
            [_, ..kept] -> done(kept)
            [] -> ""
          }
        // `\ . [ ] ( ) } + ^ $`: not a literal character (`+` keeps the
        // previous one, which still occurs at least once)
        0x5C | 0x2E | 0x5B | 0x5D | 0x28 | 0x29 | 0x7D | 0x2B | 0x5E | 0x24 ->
          done(taken)
        _ -> take_literal(more, [c, ..taken])
      }
  }
}

/// Strips the port and trailing dots (`example.com.`) from a Host header
/// value and lower-cases it.
pub fn normalise_request_host(host: String) -> String {
  drop_trailing_dots(text_ffi.strip_port(text_ffi.lowercase_host(host)))
}

/// Byte by byte (`.` is one byte): `string.drop_end` would count the
/// graphemes of the host for each dot.
fn drop_trailing_dots(host: String) -> String {
  case string.ends_with(host, ".") {
    True ->
      drop_trailing_dots(text_ffi.byte_take(host, text_ffi.byte_size(host) - 1))
    False -> host
  }
}

/// Finds the rule that applies to a request and computes the redirect
/// location (without the query string). Rules of the request host win, then
/// those of `*.parent` domains from the closest one (`a.b.example.com`:
/// `*.b.example.com`, then `*.example.com`), then those of `*`. The path is
/// compared in normalised form (`text_ffi.normalise_path`).
pub fn lookup(
  matcher: Matcher,
  host: String,
  path: String,
) -> Result(Match, Nil) {
  lookup_query(matcher, host, path, "")
}

/// `lookup`, for a request with a query string (raw, without `?`): exact
/// rules with query conditions can then match.
pub fn lookup_query(
  matcher: Matcher,
  host: String,
  path: String,
  query: String,
) -> Result(Match, Nil) {
  let #(host, vars) = request_host(host)
  lookup_normalised(
    matcher,
    host,
    text_ffi.normalise_path(path),
    Error(Nil),
    query,
    vars,
  )
  |> to_result
}

/// The outcome of looking a request up: `Stopped` when it spent its regex
/// budget. The lookup then ends there, a miss: the rules of broader hosts
/// (`*.parent`, `*`) are not tried, nor the trailing slash retry, since a
/// crafted path could otherwise reach them past the host's own regex rules.
type Lookup {
  Found(Match)
  Missed
  Stopped
}

fn to_result(found: Lookup) -> Result(Match, Nil) {
  case found {
    Found(m) -> Ok(m)
    Missed | Stopped -> Error(Nil)
  }
}

/// The normalised request host and the variables it gives.
fn request_host(host: String) -> #(String, template.RequestVars) {
  let host = normalise_request_host(host)
  // `${host}` only ever holds a host name
  let vars =
    template.RequestVars(
      host: case rule.is_host_name(host) {
        True -> host
        False -> ""
      },
      sub: "",
    )
  #(host, vars)
}

/// `lookup_query` for a normalised host and path. With `other` (the path
/// with its trailing slash added or removed), each host is retried with it
/// before the next one: the request host's rule for either form wins over
/// the rules of `*.parent` hosts and `*`.
fn lookup_normalised(
  matcher: Matcher,
  host: String,
  path: String,
  other: Result(String, Nil),
  query: String,
  vars: template.RequestVars,
) -> Lookup {
  // nested cases rather than `result.lazy_or`: no closure per step, on
  // every request
  let own = case matcher.any_host_only {
    True -> Missed
    False -> lookup_host(matcher, host, path, other, query, vars)
  }
  case own {
    Found(_) | Stopped -> own
    Missed -> {
      // one lookup per parent domain: a host longer than any DNS name (the
      // listener refuses those, the rule tester may not) matches no `*.`
      // rule
      let parents = case
        matcher.wildcards && text_ffi.byte_size(host) <= max_host_bytes
      {
        True -> lookup_wildcards(matcher, host, path, other, query, vars)
        False -> Missed
      }
      case parents {
        Found(_) | Stopped -> parents
        Missed -> lookup_host(matcher, "*", path, other, query, vars)
      }
    }
  }
}

/// `lookup_query`, retrying a miss with the trailing slash added or removed
/// (`/docs/` finds the `/docs` rule and the other way round), host by
/// host: a rule for the path as sent wins within a host, and a rule of the
/// request host, for either form, wins over `*.parent` and `*` rules.
pub fn lookup_tolerant_query(
  matcher: Matcher,
  host: String,
  path: String,
  query: String,
) -> Result(Match, Nil) {
  let #(host, vars) = request_host(host)
  tolerant_normalised(matcher, host, vars, path, query)
}

/// `lookup_query`, or `lookup_tolerant_query` when `tolerant`, for a host
/// as the redirect listener passes it: ASCII, without a port (the listener
/// refuses other Host headers). The host is normalised in one scan instead
/// of one per step of `normalise_request_host`.
pub fn lookup_listener(
  matcher: Matcher,
  host: String,
  path: String,
  query: String,
  tolerant: Bool,
) -> Result(Match, Nil) {
  let #(host, name) = text_ffi.listener_host(host)
  let vars =
    template.RequestVars(
      host: case name {
        True -> host
        False -> ""
      },
      sub: "",
    )
  case tolerant {
    True -> tolerant_normalised(matcher, host, vars, path, query)
    False ->
      lookup_normalised(
        matcher,
        host,
        text_ffi.normalise_path(path),
        Error(Nil),
        query,
        vars,
      )
      |> to_result
  }
}

fn tolerant_normalised(
  matcher: Matcher,
  host: String,
  vars: template.RequestVars,
  path: String,
  query: String,
) -> Result(Match, Nil) {
  // the host and path are normalised once for both forms (a trailing `/`
  // is kept by the normalisation, so the other form adds or drops it on
  // the normalised path)
  let normalised = text_ffi.normalise_path(path)
  let other = case normalised {
    "/" | "" -> Error(Nil)
    _ ->
      case string.ends_with(normalised, "/") {
        True -> Ok(string.drop_end(normalised, 1))
        False -> Ok(normalised <> "/")
      }
  }
  lookup_normalised(matcher, host, normalised, other, query, vars)
  |> to_result
}

/// The longest request host whose parent domains are looked up for `*.`
/// rules: the redirect listener refuses longer Host headers.
const max_host_bytes = 255

/// `*.parent` rules, from the closest parent of `host` (the label being
/// removed). `${sub}` is what the `*` stands for in the request host.
fn lookup_wildcards(
  matcher: Matcher,
  host: String,
  path: String,
  other: Result(String, Nil),
  query: String,
  vars: template.RequestVars,
) -> Lookup {
  case string.split_once(host, ".") {
    Ok(#(_, parent)) -> {
      // byte counts, not graphemes: this runs once per label of the host
      let sub = case vars.host {
        "" -> ""
        full ->
          text_ffi.byte_take(
            full,
            text_ffi.byte_size(full) - text_ffi.byte_size(parent) - 1,
          )
      }
      case
        lookup_host(
          matcher,
          "*." <> parent,
          path,
          other,
          query,
          template.RequestVars(..vars, sub:),
        )
      {
        Missed -> lookup_wildcards(matcher, parent, path, other, query, vars)
        found -> found
      }
    }
    Error(Nil) -> Missed
  }
}

/// The rules of `host` for `path`, then for `other` (the other trailing
/// slash form, when retried): a request that spent its regex budget on the
/// first is not retried.
fn lookup_host(
  matcher: Matcher,
  host: String,
  path: String,
  other: Result(String, Nil),
  query: String,
  vars: template.RequestVars,
) -> Lookup {
  case dict.get(matcher.hosts, host) {
    Error(Nil) -> Missed
    Ok(rules) ->
      case match_rules(rules, path, query, vars), other {
        Missed, Ok(other) -> match_rules(rules, other, query, vars)
        found, _ -> found
      }
  }
}

fn match_rules(
  rules: HostRules,
  path: String,
  query: String,
  vars: template.RequestVars,
) -> Lookup {
  case match_query(rules, path, query) {
    Ok(found) -> Found(found)
    Error(Nil) ->
      case match_exact(rules, path) {
        Ok(found) -> Found(found)
        Error(Nil) ->
          case match_prefix(rules, path, vars) {
            Ok(found) -> Found(found)
            Error(Nil) -> match_regex(rules, path, vars)
          }
      }
  }
}

/// Keep the original file order even when case-sensitive and folded
/// candidates came from different index groups.
fn compare_query_rules(a: QueryRule, b: QueryRule) -> order.Order {
  int.compare(list.length(b.conditions), list.length(a.conditions))
  |> order.break_tie(int.compare(a.priority, b.priority))
  |> order.break_tie(int.compare(a.file_rank, b.file_rank))
}

fn query_group(rules: List(QueryRule)) -> QueryGroup {
  let numbered = list.index_map(rules, fn(q, position) { #(position, q) })
  let #(always, conditional) =
    list.partition(numbered, fn(entry) { { entry.1 }.conditions == [] })
  let by_first =
    conditional
    |> list.reverse
    |> list.fold(dict.new(), fn(acc, entry) {
      case { entry.1 }.conditions {
        [first, ..] ->
          dict.upsert(acc, first, fn(group) {
            [entry, ..option.unwrap(group, [])]
          })
        // in `always`
        [] -> acc
      }
    })
  QueryGroup(always:, by_first:)
}

/// The rules of a group the request may match, in the group's order.
fn query_candidates(
  group: QueryGroup,
  request: List(#(String, String)),
) -> List(QueryRule) {
  request
  |> list.unique
  |> list.flat_map(fn(param) {
    dict.get(group.by_first, param) |> result.unwrap([])
  })
  |> list.append(group.always)
  |> list.sort(fn(a, b) { int.compare(a.0, b.0) })
  |> list.map(fn(entry) { entry.1 })
}

/// Exact rules with query conditions: the first whose conditions the
/// request query has (most conditions first). The query is only parsed
/// when the path has such rules.
fn match_query(
  rules: HostRules,
  path: String,
  query: String,
) -> Result(Match, Nil) {
  case dict.size(rules.exact_query), query {
    0, _ | _, "" -> Error(Nil)
    _, _ -> {
      let exact_group = dict.get(rules.exact_query, path)
      let folded_group = case rules.exact_query_ci {
        True -> dict.get(rules.exact_query, string.lowercase(path))
        False -> Error(Nil)
      }
      case exact_group, folded_group {
        Error(Nil), Error(Nil) -> Error(Nil)
        _, _ -> {
          let request = rule.request_query(query)
          let candidates = fn(group) {
            group
            |> result.map(query_candidates(_, request))
            |> result.unwrap([])
          }
          let exact =
            candidates(exact_group)
            |> list.filter(fn(q) { !q.case_insensitive })
          let folded =
            candidates(folded_group)
            |> list.filter(fn(q) { q.case_insensitive })
          // each list is in match order already (sorted when built): only
          // rules from both need sorting again
          let found = case exact, folded {
            [], found | found, [] -> found
            _, _ ->
              list.append(exact, folded)
              |> list.sort(compare_query_rules)
          }
          found
          |> list.find(fn(q) { rule.query_matches(q.conditions, request) })
          |> result.map(fn(q) { q.match })
        }
      }
    }
  }
}

/// The target is used as written: substitutions are for prefix and regex
/// rules.
fn match_exact(rules: HostRules, path: String) -> Result(Match, Nil) {
  case dict.get(rules.exact, path) {
    Ok(found) -> Ok(found)
    Error(Nil) ->
      case dict.size(rules.exact_ci) {
        0 -> Error(Nil)
        _ -> dict.get(rules.exact_ci, string.lowercase(path))
      }
  }
}

fn match_prefix(
  rules: HostRules,
  path: String,
  vars: template.RequestVars,
) -> Result(Match, Nil) {
  let found = candidates(rules.prefix, path)
  let found = case is_empty(rules.prefix_ci) {
    True -> found
    False ->
      list.append(candidates(rules.prefix_ci, string.lowercase(path)), found)
  }
  let found = case found {
    [] -> []
    _ ->
      list.filter_map(found, fn(p) {
        let remainder = remainder_after(p.source, p.case_insensitive, path)
        // whole segments: `/blog` matches `/blog` and `/blog/…`, not `/blogger`
        case
          !p.whole_segments || rule.on_segment_boundary(p.source, remainder)
        {
          True -> Ok(#(p, remainder))
          False -> Error(Nil)
        }
      })
  }
  case found {
    [] -> Error(Nil)
    [only] -> prefix_location(only, path, vars)
    _ ->
      // Shortest remainder means the longest prefix consumed from this
      // request. Unicode lower-casing can change source byte lengths, so
      // original source lengths cannot rank mixed matching modes.
      // A refused target leaves the request to the next candidate.
      found
      |> list.sort(fn(a, b) {
        int.compare(text_ffi.byte_size(a.1), text_ffi.byte_size(b.1))
        |> order.break_tie(int.compare({ a.0 }.priority, { b.0 }.priority))
        |> order.break_tie(int.compare({ a.0 }.rank, { b.0 }.rank))
      })
      |> list.find_map(prefix_location(_, path, vars))
  }
}

/// The location of a matched prefix rule, unless its substitution would
/// leave the target's host: the rule does not apply then.
fn prefix_location(
  candidate: #(PrefixRule, String),
  path: String,
  vars: template.RequestVars,
) -> Result(Match, Nil) {
  let #(p, remainder) = candidate
  template.expand_template(p.template, [path, remainder], vars)
  |> template.guard_location(p.guard, _, vars)
  |> result.map(fn(location) {
    Match(p.redirect, text_ffi.header_value(location))
  })
}

/// Whether rule `r`, which matches `path`, would redirect a request for
/// `host`: false when the substitution of a prefix or regex rule would
/// leave its target's host, the request then going to the next rule. For
/// the URL testers, which check every rule, not only the one that applies:
/// the rule is looked up alone, enabled, as the listener would run it.
pub fn target_allowed(r: Rule, host: String, path: String) -> Bool {
  case r.kind {
    Exact -> True
    Prefix | Regex ->
      build_at(
        [rule.Rule(..r, enabled: True, starts_at: "", expires_at: "")],
        0,
      )
      |> lookup(host, path)
      |> result.is_ok
  }
}

/// The rest of a normalized path after the normalized source of a matching
/// prefix rule. Shared with explanations to preserve Unicode boundaries.
pub fn prefix_remainder(r: Rule, path: String) -> String {
  remainder_after(r.source, r.case_insensitive, path)
}

fn remainder_after(
  source: String,
  case_insensitive: Bool,
  path: String,
) -> String {
  case case_insensitive {
    False -> text_ffi.byte_drop(path, text_ffi.byte_size(source))
    // cut where the lower-cased prefix ends, in bytes, like the index
    True -> drop_lowered(path, text_ffi.byte_size(string.lowercase(source)))
  }
}

fn match_regex(
  rules: HostRules,
  path: String,
  vars: template.RequestVars,
) -> Lookup {
  let indexed = case candidates(rules.regex, path) {
    // none or one is in rank order already
    [_, _, ..] as indexed ->
      list.sort(indexed, fn(a, b) { int.compare(a.rank, b.rank) })
    indexed -> indexed
  }
  run_regexes(indexed, rules.regex_unindexed, path, vars, 0, 0, 0)
}

/// Reductions the regex rules of one host may cost a request in all. A run
/// that exhausts the PCRE limit costs about 13 000, a usual one under 300:
/// this is some 15 exhausted runs, far above what real rules spend, but it
/// bounds a crafted path that costs every unindexed regex just under the
/// limit (which `max_exhausted_runs` does not see).
const regex_reductions_budget = 200_000

/// Reading the reduction count costs about a hundred reductions: it is read
/// every `budget_check_every` runs only, so that the usual handful of regex
/// rules costs nothing more. The cost of the runs before the first reading
/// is not counted (at most `budget_check_every` runs, each capped).
const budget_check_every = 32

/// Regex runs that may exhaust their budget before a request stops trying
/// the next regex rules of a host: each run is capped, but a crafted path
/// could otherwise cost the cap once per regex rule. Like
/// `regex_reductions_budget`, per host a request is looked up under (the
/// request host, its `*.parent` levels, `*`; twice when trailing slashes
/// are ignored): a bounded number of times.
const max_exhausted_runs = 3

/// Runs the regex rules of two lists sorted by rank, merged in rank order,
/// until one matches, or the request spent its regex budget: `runs` so far,
/// and the reduction count past which it stops (`until`, 0 until measured).
fn run_regexes(
  a: List(RegexRule),
  b: List(RegexRule),
  path: String,
  vars: template.RequestVars,
  exhausted: Int,
  runs: Int,
  until: Int,
) -> Lookup {
  let next = case a, b {
    [], [] -> Error(Nil)
    [x, ..rest], [] -> Ok(#(x, rest, []))
    [], [y, ..rest] -> Ok(#(y, [], rest))
    [x, ..rest_a], [y, ..] if x.rank < y.rank -> Ok(#(x, rest_a, b))
    _, [y, ..rest_b] -> Ok(#(y, a, rest_b))
  }
  let runs = runs + 1
  let until = case runs % budget_check_every {
    0 ->
      case until, regex_ffi.reductions() {
        0, now -> now + regex_reductions_budget
        until, now if now > until -> -1
        until, _ -> until
      }
    _ -> until
  }
  case next {
    Error(Nil) -> Missed
    // over budget: the lookup stops, counted like an exhausted run
    Ok(_) if until < 0 -> {
      regex_ffi.count_regex_limit()
      Stopped
    }
    Ok(#(entry, a, b)) ->
      case regex_ffi.regex_run(entry.regex, path) {
        Ok(captures) ->
          case
            template.guard_location(
              entry.guard,
              template.expand_template(entry.template, captures, vars),
              vars,
            )
          {
            Ok(location) ->
              Found(Match(entry.redirect, text_ffi.header_value(location)))
            // the substitution would leave the target's host: try the next
            Error(Nil) -> run_regexes(a, b, path, vars, exhausted, runs, until)
          }
        Error(regex_ffi.NoMatch) ->
          run_regexes(a, b, path, vars, exhausted, runs, until)
        // a run exhausting its budget is counted by `regex_run`
        Error(regex_ffi.LimitExceeded) ->
          case exhausted + 1 >= max_exhausted_runs {
            True -> Stopped
            False -> run_regexes(a, b, path, vars, exhausted + 1, runs, until)
          }
      }
  }
}

/// Builds the final `Location` header value: appends the request query
/// string when the rule asks for it (before a `#fragment` of the target)
/// and strips any CR/LF characters.
pub fn location(m: Match, query: Result(String, Nil)) -> String {
  case m.redirect.preserve_query, query {
    True, Ok(q) if q != "" -> {
      let #(url, fragment) = case string.split_once(m.location, "#") {
        Ok(#(url, fragment)) -> #(url, "#" <> fragment)
        Error(Nil) -> #(m.location, "")
      }
      // a header value must be ASCII: captures, and the query, may hold
      // decoded characters
      text_ffi.header_value(merge_query(url, q) <> fragment)
    }
    _, _ -> m.location
  }
}

/// Appends the request query to the target URL, after the target's own
/// parameters, which win: a request parameter the target sets (by its
/// decoded name) is dropped. A target ending in `?` or `&` gets no extra
/// separator.
fn merge_query(url: String, query: String) -> String {
  case string.split_once(url, "?") {
    Error(Nil) -> url <> "?" <> query
    Ok(#(_, target_query)) -> {
      let kept = case rule.request_query(target_query) {
        [] -> query
        target ->
          query
          |> string.split("&")
          |> list.filter(fn(pair) {
            case rule.request_query(pair) {
              [#(name, _)] -> !result.is_ok(list.key_find(target, name))
              // empty or malformed: kept as the request sent it
              _ -> pair != ""
            }
          })
          |> string.join("&")
      }
      case kept, string.ends_with(url, "?") || string.ends_with(url, "&") {
        "", _ -> url
        _, True -> url <> kept
        _, False -> url <> "&" <> kept
      }
    }
  }
}

pub type UrlResolution {
  Redirected(match: Match, location: String)
  NotMatched
  BadUrl
}

/// Resolves an absolute URL the way the redirect listener would (used by the
/// admin and API URL testers), with the same trailing slash handling.
pub fn resolve_url(
  matcher: Matcher,
  url: String,
  ignore_trailing_slash: Bool,
) -> UrlResolution {
  case uri.parse(string.trim(url)) {
    Ok(uri.Uri(host: option.Some(host), path:, query:, ..)) -> {
      let path = case path {
        "" -> "/"
        p -> p
      }
      let request_query = option.unwrap(query, "")
      let found = case ignore_trailing_slash {
        True -> lookup_tolerant_query(matcher, host, path, request_query)
        False -> lookup_query(matcher, host, path, request_query)
      }
      case found {
        Ok(m) -> Redirected(m, location(m, option.to_result(query, Nil)))
        Error(Nil) -> NotMatched
      }
    }
    _ -> BadUrl
  }
}
