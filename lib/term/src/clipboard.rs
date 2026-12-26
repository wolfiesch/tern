//! Clipboard protocols: OSC 52 (plain text) and OSC 5522 (arbitrary MIME
//! typed data, with permission prompts), plus the mode-5522 paste event.
//!
//! Every entry point takes the complete OSC payload *including* the numeric
//! code and its `;` — what the parser's `Osc` event carries — and returns
//! [`ClipboardAction`]s for the embedder. Replies are OSC payloads: the
//! embedder frames them as `ESC ] <payload> ST` and writes them to the child.
//! A clipboard read's whole answer is one [`ClipboardAction::ReadAnswer`],
//! written as whole packets so it never holds up typed input.

use std::collections::{HashMap, VecDeque};

use stencil_encoding::base64::{Decoder, Engine as _, STANDARD, decode_python};

use crate::notify::sanitize_id;

/// Which system selection a request targets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ClipboardTarget {
	/// The clipboard: `c` (and its xterm alias `s`) in OSC 52, the default in
	/// OSC 5522.
	Clipboard,
	/// The primary selection: `p` in OSC 52, `loc=primary` in OSC 5522.
	PrimarySelection,
}

impl ClipboardTarget {
	/// The OSC 52 `where` field character that names this target.
	pub(crate) const fn osc52_char(self) -> u8 {
		match self {
			Self::Clipboard => b'c',
			Self::PrimarySelection => b'p',
		}
	}

	/// The target an OSC 52 `where` field character names, if any. Like kitty,
	/// `c` and `s` both mean the clipboard and `p` the primary selection; every
	/// other character (xterm's cut buffers `0`-`7`) is ignored.
	pub(crate) const fn from_osc52_char(c: u8) -> Option<Self> {
		match c {
			b'c' | b's' => Some(Self::Clipboard),
			b'p' => Some(Self::PrimarySelection),
			_ => None,
		}
	}

	/// Index into per-target arrays.
	const fn index(self) -> usize {
		match self {
			Self::Clipboard => 0,
			Self::PrimarySelection => 1,
		}
	}
}

/// Whether reads of one selection are allowed outright, need a prompt, or are
/// refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReadMode {
	/// Allowed by policy, no prompt.
	Allow,
	/// The embedder must ask the user (unless the request is only listing the
	/// available MIME types, which is always allowed).
	Ask,
	/// Refused by policy.
	Deny,
}

/// What programs running in the terminal may do with the system selections:
/// kitty's `clipboard_control` option plus `clipboard_max_size`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClipboardPolicy {
	/// `write-clipboard`: allow OSC 52/5522 writes to the clipboard.
	pub write_clipboard:    bool,
	/// `read-clipboard`: allow reads of the clipboard without a prompt.
	pub read_clipboard:     bool,
	/// `read-clipboard-ask`: prompt before reads of the clipboard.
	pub read_clipboard_ask: bool,
	/// `write-primary`: allow writes to the primary selection.
	pub write_primary:      bool,
	/// `read-primary`: allow reads of the primary selection without a prompt.
	pub read_primary:       bool,
	/// `read-primary-ask`: prompt before reads of the primary selection.
	pub read_primary_ask:   bool,
	/// kitty's historical `no-append` value. kitty no longer acts on it (the
	/// OSC 52 copy-concatenation extension it controlled was removed), so it
	/// only round-trips through [`ClipboardPolicy::from_option_string`].
	pub no_append:          bool,
	/// `clipboard_max_size` in bytes: writes longer than this are truncated.
	/// Zero means no limit.
	pub max_write_bytes:    usize,
}

impl Default for ClipboardPolicy {
	/// kitty's default `clipboard_control`
	/// (`write-clipboard write-primary read-clipboard-ask read-primary-ask`)
	/// and the default `clipboard_max_size` of 512 MiB.
	fn default() -> Self {
		Self {
			write_clipboard:    true,
			read_clipboard:     false,
			read_clipboard_ask: true,
			write_primary:      true,
			read_primary:       false,
			read_primary_ask:   true,
			no_append:          false,
			max_write_bytes:    512 * 1024 * 1024,
		}
	}
}

impl ClipboardPolicy {
	/// Parses a `clipboard_control` option string: space separated words, as in
	/// kitty. Unknown words are ignored (kitty's option parser does not
	/// validate them either); every flag starts out off, matching the way the
	/// option replaces the whole value.
	pub fn from_option_string(value: &str) -> Self {
		let mut p = Self {
			write_clipboard:    false,
			read_clipboard:     false,
			read_clipboard_ask: false,
			write_primary:      false,
			read_primary:       false,
			read_primary_ask:   false,
			no_append:          false,
			max_write_bytes:    512 * 1024 * 1024,
		};
		for word in value.split_whitespace() {
			match word.to_ascii_lowercase().as_str() {
				"write-clipboard" => p.write_clipboard = true,
				"read-clipboard" => p.read_clipboard = true,
				"read-clipboard-ask" => p.read_clipboard_ask = true,
				"write-primary" => p.write_primary = true,
				"read-primary" => p.read_primary = true,
				"read-primary-ask" => p.read_primary_ask = true,
				"no-append" => p.no_append = true,
				_ => (),
			}
		}
		p
	}

	/// How a read of `target` is handled: the ask flag wins over the plain
	/// allow flag, as in kitty.
	pub(crate) const fn read_mode(&self, target: ClipboardTarget) -> ReadMode {
		let (allow, ask) = match target {
			ClipboardTarget::Clipboard => (self.read_clipboard, self.read_clipboard_ask),
			ClipboardTarget::PrimarySelection => (self.read_primary, self.read_primary_ask),
		};
		if ask {
			ReadMode::Ask
		} else if allow {
			ReadMode::Allow
		} else {
			ReadMode::Deny
		}
	}

	/// Whether writes to `target` are allowed outright.
	pub(crate) const fn allows_write(&self, target: ClipboardTarget) -> bool {
		match target {
			ClipboardTarget::Clipboard => self.write_clipboard,
			ClipboardTarget::PrimarySelection => self.write_primary,
		}
	}
}

/// Which protocol a request arrived on; decides the reply format.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protocol {
	/// OSC 52: a base64 text reply, or silence when refused.
	Osc52,
	/// OSC 5522: `status=` packets.
	Osc5522,
}

/// A `status=` code in an OSC 5522 reply, from the protocol documentation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClipboardStatus {
	/// The request was accepted; data packets follow.
	Ok,
	/// A chunk of data for one MIME type follows.
	Data,
	/// The transfer finished.
	Done,
	/// The requested selection does not exist on this system.
	Enosys,
	/// The user or the system refused permission.
	Eperm,
	/// Another client is using the selection.
	Ebusy,
	/// An I/O error occurred.
	Eio,
	/// A packet was malformed (usually invalid base64).
	Einval,
}

impl ClipboardStatus {
	/// The status word as it appears in the reply.
	const fn as_str(self) -> &'static str {
		match self {
			Self::Ok => "OK",
			Self::Data => "DATA",
			Self::Done => "DONE",
			Self::Enosys => "ENOSYS",
			Self::Eperm => "EPERM",
			Self::Ebusy => "EBUSY",
			Self::Eio => "EIO",
			Self::Einval => "EINVAL",
		}
	}
}

/// A read the terminal must answer: what to read, and how to frame the answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadRequest {
	/// The selection to read.
	pub target:   ClipboardTarget,
	/// The MIME types the program asked for; `.` means "list what you have".
	pub mimes:    Vec<String>,
	/// Which protocol the request came in on, which fixes the reply format.
	pub protocol: Protocol,
	/// The multiplexer `id` key, echoed in every reply packet.
	pub id:       String,
	/// The `name` metadata value (a human readable program name); used for the
	/// permission prompt only, never echoed.
	pub app_name: String,
	/// The `pw` metadata value; used for the permission prompt only.
	pub password: String,
	/// A one-time password to include in every reply packet (`pw=`); set for
	/// the unsolicited paste event, whose data a read using it receives.
	pub otp:      String,
}

impl ReadRequest {
	/// A plain text read, as OSC 52 asks for.
	pub(crate) fn text(target: ClipboardTarget) -> Self {
		Self {
			target,
			mimes: vec![stencil_filetype::mime::TEXT_PLAIN.to_owned()],
			protocol: Protocol::Osc52,
			id: String::new(),
			app_name: String::new(),
			password: String::new(),
			otp: String::new(),
		}
	}

	/// Whether this request only asks for the list of available MIME types,
	/// which never needs a permission prompt.
	pub fn is_mime_list_request(&self) -> bool {
		self.mimes.len() == 1 && self.mimes[0] == "."
	}

	/// The reply for a refused, unavailable or otherwise failed read. OSC 52
	/// has no error reporting, so it gets an empty text reply (which is also
	/// what kitty sends when the selection is empty or the request refused).
	pub(crate) fn error_reply(&self, status: ClipboardStatus) -> Vec<u8> {
		match self.protocol {
			Protocol::Osc52 => osc52_reply(self.target, b""),
			Protocol::Osc5522 => self.status_reply(status),
		}
	}

	/// The `5522;type=read:status=<status>` packet head, with the `loc`, `id`,
	/// `mime` and `pw` fields kitty includes.
	fn head(&self, status: ClipboardStatus, mime: Option<&str>) -> String {
		let mut out = format!("5522;type=read:status={}", status.as_str());
		if status == ClipboardStatus::Ok && self.target == ClipboardTarget::PrimarySelection {
			out.push_str(":loc=primary");
		}
		if !self.id.is_empty() {
			out.push_str(":id=");
			out.push_str(&self.id);
		}
		if let Some(mime) = mime.filter(|m| !m.is_empty()) {
			out.push_str(":mime=");
			out.push_str(&STANDARD.encode(mime.as_bytes()));
		}
		if !self.otp.is_empty() {
			out.push_str(":pw=");
			out.push_str(&STANDARD.encode(self.otp.as_bytes()));
		}
		out
	}

	/// A `status=<status>` packet with no data payload.
	pub(crate) fn status_reply(&self, status: ClipboardStatus) -> Vec<u8> {
		self.head(status, None).into_bytes()
	}

	/// One `status=DATA` packet carrying `chunk` for `mime`. An empty chunk
	/// produces a packet with no payload section at all, as in kitty.
	pub(crate) fn data_reply(&self, mime: &str, chunk: &[u8]) -> Vec<u8> {
		let mut out = self.head(ClipboardStatus::Data, Some(mime)).into_bytes();
		if !chunk.is_empty() {
			out.push(b';');
			out.extend_from_slice(STANDARD.encode(chunk).as_bytes());
		}
		out
	}

	/// The `status=DONE` packet that ends a successful read.
	pub(crate) fn done_reply(&self) -> Vec<u8> {
		self.status_reply(ClipboardStatus::Done)
	}

	/// The data packets for one MIME type: `data` split into chunks of at most
	/// 4096 bytes (before encoding), sent sequentially.
	pub(crate) fn data_replies(&self, mime: &str, data: &[u8]) -> Vec<Vec<u8>> {
		data
			.chunks(READ_CHUNK_SIZE)
			.map(|chunk| self.data_reply(mime, chunk))
			.collect()
	}

	/// The single `status=DATA` packet that answers a `.` request: the
	/// available MIME types, space separated and newline terminated (empty when
	/// there are none, in which case the packet still goes out).
	pub(crate) fn mime_list_reply(&self, mime_types: &[String]) -> Vec<u8> {
		let mut payload = mime_types.join(" ");
		if !payload.is_empty() {
			payload.push('\n');
		}
		self.data_reply(".", payload.as_bytes())
	}
}

/// The chunk size of OSC 5522 data packets, in bytes before encoding.
pub(crate) const READ_CHUNK_SIZE: usize = 4096;

/// The base64 text reply to an OSC 52 read: `52;<c|p>;<base64 of the text>`.
/// `data` is the selection's text (empty when it is unavailable or the request
/// was refused).
pub(crate) fn osc52_reply(target: ClipboardTarget, data: &[u8]) -> Vec<u8> {
	let mut out = format!("52;{};", target.osc52_char() as char).into_bytes();
	out.extend_from_slice(STANDARD.encode(data).as_bytes());
	out
}

/// A pending permission prompt: the embedder shows it and answers with
/// [`Clipboard::resolve_permission`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PermissionRequest {
	/// The selection the program wants to touch.
	pub target:    ClipboardTarget,
	/// `true` for a write, `false` for a read.
	pub for_write: bool,
	/// The program's human readable name (`name` metadata); empty when it sent
	/// none, in which case a simple yes/no prompt is enough.
	pub app_name:  String,
	/// The program's password (`pw` metadata); empty when it sent none.
	pub password:  String,
	/// Identifies this prompt for [`Clipboard::resolve_permission`].
	token:         u64,
}

/// The user's answer to a permission prompt: allow, always, deny, or ban.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PermissionAnswer {
	/// Allow this request only.
	Allow,
	/// Allow this request and every later one using the same password.
	Always,
	/// Refuse this request.
	Deny,
	/// Refuse this request and every later one using the same password.
	Ban,
}

/// What the embedder must do for one OSC 52 or OSC 5522 request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ClipboardAction {
	/// Set `target` to this data: MIME type → bytes, in order (aliases appear
	/// as separate entries sharing the data).
	Write {
		/// The selection to write.
		target: ClipboardTarget,
		/// The data to place on the selection.
		data:   Vec<(String, Vec<u8>)>,
	},
	/// Read `target` and answer with the request's reply builders; for OSC 52
	/// answer with [`osc52_reply`].
	Read(ReadRequest),
	/// Ask the user; answer with [`Clipboard::resolve_permission`].
	AskPermission(PermissionRequest),
	/// Send these bytes to the program, framed as `ESC ] <payload> ST`.
	Reply(Vec<u8>),
	/// One clipboard read's whole answer: packets in order, each framed as
	/// `ESC ] <payload> ST` and written as a whole packet behind the program's
	/// input, so a large paste never holds up a typed key.
	ReadAnswer(Vec<Vec<u8>>),
}

/// A remembered password: what the user always allows or bans for it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Grant {
	read:      bool,
	write:     bool,
	read_ban:  bool,
	write_ban: bool,
}

/// One in-flight write: OSC 52 sends its data in one or more sequential
/// escape codes, OSC 5522 in a whole packet stream.
#[derive(Debug)]
struct WriteState {
	target:             ClipboardTarget,
	/// Decoded data per MIME type, in the order the types were first seen.
	mimes:              Vec<(String, Vec<u8>)>,
	/// Index in `mimes` of the type currently receiving data.
	current:            Option<usize>,
	decoder:            Decoder,
	/// MIME type → the type it aliases (`walias` packets).
	aliases:            Vec<(String, String)>,
	/// Bytes written so far, counted like kitty's temp file position (data
	/// abandoned when a type is restarted still counts).
	written:            usize,
	/// The size limit was hit; further data is dropped.
	truncated:          bool,
	/// OSC 5522 metadata used by the replies and the permission prompt.
	id:                 String,
	app_name:           String,
	password:           String,
	/// The permission prompt is outstanding.
	permission_pending: bool,
	/// The data is complete but must wait for the permission answer.
	commit_pending:     bool,
	/// The token of the outstanding permission prompt; zero when none.
	ask_token:          u64,
}

impl WriteState {
	/// A new write for `target`.
	fn new(target: ClipboardTarget) -> Self {
		Self {
			target,
			mimes: Vec::new(),
			current: None,
			decoder: Decoder::default(),
			aliases: Vec::new(),
			written: 0,
			truncated: false,
			id: String::new(),
			app_name: String::new(),
			password: String::new(),
			permission_pending: false,
			commit_pending: false,
			ask_token: 0,
		}
	}

	/// Starts (or restarts) the data for `mime`, dropping anything decoded for
	/// it by an earlier run of packets, as kitty does by overwriting the type's
	/// position in its temp file.
	fn start(&mut self, mime: &str) -> usize {
		if let Some(idx) = self.mimes.iter().position(|(name, _)| name == mime) {
			self.mimes[idx].1.clear();
			idx
		} else {
			self.mimes.push((mime.to_owned(), Vec::new()));
			self.mimes.len() - 1
		}
	}

	/// Appends base64 data for `mime`, dropping the chunk (and any partial
	/// quantum) when it is not valid base64.
	fn add_base64(&mut self, mime: &str, chunk: &[u8], max_bytes: usize) {
		if let Some(idx) = self.current
			&& self.mimes[idx].0 != mime
		{
			self.current = None;
			self.decoder.reset();
		}
		let idx = if let Some(idx) = self.current {
			idx
		} else {
			let idx = self.start(mime);
			self.current = Some(idx);
			idx
		};
		if self.truncated {
			return;
		}
		let Some(decoded) = self.decoder.feed(chunk) else {
			tracing::debug!(kind = "clipboard", bytes = chunk.len(), "malformed clipboard encoding");
			return;
		};
		if decoded.is_empty() {
			return;
		}
		self.mimes[idx].1.extend_from_slice(&decoded);
		self.written += decoded.len();
		if max_bytes > 0 && self.written > max_bytes {
			self.truncated = true;
			tracing::debug!(
				kind = "clipboard",
				bytes = self.written,
				reason = "size limit",
				"clipboard write truncated"
			);
		}
	}

	/// Ends the data for the type being written (the next type starts a fresh
	/// quantum, as in kitty).
	fn flush(&mut self) {
		self.current = None;
		self.decoder.reset();
	}

	/// A `5522;type=write:status=<status>[:id=<id>]` reply.
	fn reply(&self, status: ClipboardStatus) -> Vec<u8> {
		let mut out = format!("5522;type=write:status={}", status.as_str());
		if !self.id.is_empty() {
			out.push_str(":id=");
			out.push_str(&self.id);
		}
		out.into_bytes()
	}

	/// The finished data: aliases expanded, as kitty resolves them at commit
	/// time.
	fn into_data(self) -> Vec<(String, Vec<u8>)> {
		let mut data = self.mimes;
		for (alias, source) in &self.aliases {
			if let Some((_, source_data)) = data.iter().find(|(name, _)| name == source) {
				let source_data = source_data.clone();
				if let Some(slot) = data.iter_mut().find(|(name, _)| name == alias) {
					slot.1 = source_data;
				} else {
					data.push((alias.clone(), source_data));
				}
			}
		}
		data
	}
}

/// The pending clipboard work of one screen.
#[derive(Debug)]
pub(crate) struct Clipboard {
	policy:       ClipboardPolicy,
	/// Whether each selection exists on this system; writes and reads of a
	/// missing selection fail with `ENOSYS` (OSC 5522) or an empty reply.
	available:    [bool; 2],
	/// The single in-flight OSC 5522 write.
	write:        Option<WriteState>,
	/// In-flight OSC 52 writes, one per target (their data arrives chunked).
	osc52_writes: HashMap<ClipboardTarget, WriteState>,
	/// Read requests waiting for the user's permission.
	asks:         HashMap<u64, ReadRequest>,
	next_token:   u64,
	/// Password grants, keyed by the password the program supplied.
	grants:       HashMap<String, Grant>,
	/// Paste events the program has not read yet, oldest first.
	pastes:       VecDeque<Paste>,
}

/// A paste event's data, held for the program's read with its one-time
/// password: the terminal answers it, whatever the read policy says, since
/// the user handed the program this data.
#[derive(Debug)]
struct Paste {
	password: String,
	target:   ClipboardTarget,
	/// MIME type → bytes, most preferred first.
	data:     Vec<(String, Vec<u8>)>,
}

/// How many unread paste events are held; a newer one drops the oldest.
const HELD_PASTES: usize = 4;

impl Clipboard {
	/// A clipboard with `policy`; both selections are assumed to exist until
	/// [`Clipboard::set_available`] says otherwise.
	pub(crate) fn new(policy: ClipboardPolicy) -> Self {
		Self {
			policy,
			available: [true, true],
			write: None,
			osc52_writes: HashMap::new(),
			asks: HashMap::new(),
			next_token: 1,
			grants: HashMap::new(),
			pastes: VecDeque::new(),
		}
	}

	/// Replaces the policy (a config reload).
	pub(crate) const fn set_policy(&mut self, policy: ClipboardPolicy) {
		self.policy = policy;
	}

	/// Records whether `target` exists on this system; the primary selection is
	/// not available everywhere.
	pub(crate) const fn set_available(&mut self, target: ClipboardTarget, available: bool) {
		self.available[target.index()] = available;
	}

	/// Whether `target` exists on this system.
	pub(crate) const fn available(&self, target: ClipboardTarget) -> bool {
		self.available[target.index()]
	}

	/// Drops in-flight protocol state (a terminal reset): pending writes, reads,
	/// permission prompts and unread pastes. Password grants survive, as they
	/// do in kitty.
	pub(crate) fn reset(&mut self) {
		self.write = None;
		self.osc52_writes.clear();
		self.asks.clear();
		self.pastes.clear();
	}

	/// OSC 52: `payload` is the complete escape code payload (`52;…`). `more`
	/// is the parser's flag for a chunk of an oversized payload: the data is
	/// appended to the in-flight write for the target instead of finishing it.
	pub(crate) fn osc52(&mut self, payload: &[u8], more: bool) -> Vec<ClipboardAction> {
		let _span = tracing::trace_span!("osc52", bytes = payload.len()).entered();
		let Some(data) = payload.strip_prefix(b"52;") else {
			return Vec::new();
		};
		let (where_field, data) = split_once(data, b';');
		let mut targets = Vec::new();
		for target in [ClipboardTarget::Clipboard, ClipboardTarget::PrimarySelection] {
			// A chunk after the first names no target: it continues the
			// write in flight rather than starting one on the clipboard.
			let named = if where_field.is_empty() {
				self.osc52_writes.contains_key(&target)
			} else {
				where_field
					.iter()
					.any(|&c| ClipboardTarget::from_osc52_char(c) == Some(target))
			};
			if named {
				targets.push(target);
			}
		}
		if where_field.is_empty() && targets.is_empty() {
			targets.push(ClipboardTarget::Clipboard);
		}
		if data == b"?" {
			return targets
				.into_iter()
				.flat_map(|target| self.read_request_actions(ReadRequest::text(target)))
				.collect();
		}
		let mut actions = Vec::new();
		for target in targets {
			let state = self
				.osc52_writes
				.entry(target)
				.or_insert_with(|| WriteState::new(target));
			state.add_base64(stencil_filetype::mime::TEXT_PLAIN, data, self.policy.max_write_bytes);
			if more {
				// kitty stops at the first target for a partial chunk, so the
				// others neither accumulate nor finish.
				break;
			}
			let state = self.osc52_writes.remove(&target).expect("just inserted");
			actions.extend(self.finish_osc52_write(state));
		}
		actions
	}

	/// Finishes an OSC 52 write when the last chunk of its payload arrived.
	/// Nothing happens when the policy refuses it or the target does not exist,
	/// because OSC 52 has no way to report either.
	fn finish_osc52_write(&self, state: WriteState) -> Vec<ClipboardAction> {
		if !self.policy.allows_write(state.target) || !self.available(state.target) {
			tracing::debug!(
				kind = "osc52",
				reason = "policy or unavailable target",
				"clipboard write denied"
			);
			return Vec::new();
		}
		vec![ClipboardAction::Write { target: state.target, data: state.into_data() }]
	}

	/// OSC 5522: `payload` is the complete escape code payload (`5522;…`).
	pub(crate) fn osc5522(&mut self, payload: &[u8]) -> Vec<ClipboardAction> {
		let _span = tracing::trace_span!("osc5522", bytes = payload.len()).entered();
		let Some(data) = payload.strip_prefix(b"5522;") else {
			return Vec::new();
		};
		let (metadata, payload) = split_once(data, b';');
		let Some(meta) = Metadata::parse(metadata) else {
			tracing::debug!(kind = "osc5522", bytes = metadata.len(), "malformed clipboard metadata");
			return Vec::new();
		};
		match meta.get("type") {
			"read" => self.osc5522_read(&meta, payload),
			"write" => self.osc5522_write(&meta),
			"walias" => self.osc5522_alias(&meta, payload),
			"wdata" => self.osc5522_data(&meta, payload),
			_ => Vec::new(),
		}
	}

	/// `type=read`: the program wants data out of a selection.
	fn osc5522_read(&mut self, meta: &Metadata, payload: &[u8]) -> Vec<ClipboardAction> {
		let Some(decoded) = decode_python(payload) else {
			tracing::debug!(kind = "osc5522", bytes = payload.len(), "malformed clipboard encoding");
			return Vec::new();
		};
		let Ok(list) = String::from_utf8(decoded) else {
			tracing::debug!(kind = "osc5522", bytes = payload.len(), "malformed clipboard mime list");
			return Vec::new();
		};
		let request = ReadRequest {
			target:   meta.target(),
			mimes:    list.split_whitespace().map(ToOwned::to_owned).collect(),
			protocol: Protocol::Osc5522,
			id:       sanitize_id(meta.get("id")),
			app_name: meta.get("name").to_owned(),
			password: meta.get("pw").to_owned(),
			otp:      String::new(),
		};
		if let Some(paste) = self.take_paste(&request) {
			return paste_reply(&request, &paste.data);
		}
		self.read_request_actions(request)
	}

	/// The unread paste `request` reads with its one-time password, which
	/// (like kitty's grants) only counts with a human readable name.
	fn take_paste(&mut self, request: &ReadRequest) -> Option<Paste> {
		if request.password.is_empty()
			|| request.app_name.is_empty()
			|| request.is_mime_list_request()
		{
			return None;
		}
		let at = self
			.pastes
			.iter()
			.position(|p| p.password == request.password && p.target == request.target)?;
		self.pastes.remove(at)
	}

	/// `type=write`: starts a fresh write, replacing any in-flight one.
	fn osc5522_write(&mut self, meta: &Metadata) -> Vec<ClipboardAction> {
		let state = WriteState {
			id: sanitize_id(meta.get("id")),
			app_name: meta.get("name").to_owned(),
			password: meta.get("pw").to_owned(),
			..WriteState::new(meta.target())
		};
		self.write = Some(state);
		self.write_request_actions()
	}

	/// `type=walias`: makes `mime` available under a list of aliases.
	fn osc5522_alias(&mut self, meta: &Metadata, payload: &[u8]) -> Vec<ClipboardAction> {
		let mime = meta.get("mime").to_owned();
		let Some(state) = self.write.as_mut() else {
			return Vec::new();
		};
		if mime.is_empty() {
			return Vec::new();
		}
		let Some(decoded) = decode_python(payload).and_then(|d| String::from_utf8(d).ok()) else {
			return Vec::new();
		};
		for alias in decoded.split_whitespace() {
			state.aliases.push((alias.to_owned(), mime.clone()));
		}
		Vec::new()
	}

	/// `type=wdata`: a data chunk, or the end-of-transmission packet.
	fn osc5522_data(&mut self, meta: &Metadata, payload: &[u8]) -> Vec<ClipboardAction> {
		let max_bytes = self.policy.max_write_bytes;
		let mime = meta.get("mime");
		let Some(state) = self.write.as_mut() else {
			return Vec::new();
		};
		if mime.is_empty() {
			state.flush();
		} else {
			state.add_base64(mime, payload, max_bytes);
			return Vec::new();
		}
		self.finish_5522_write()
	}

	/// Refuses the in-flight write with `status`, dropping it.
	fn deny_write(&mut self, status: ClipboardStatus) -> ClipboardAction {
		tracing::debug!(kind = "osc5522", reason = ?status, "clipboard write denied");
		let reply = self
			.write
			.take()
			.map_or_default(|state| state.reply(status));
		ClipboardAction::Reply(reply)
	}

	/// Checks a fresh (or refreshed) OSC 5522 write against the policy, asking
	/// the user when it needs a password they have not already granted.
	fn write_request_actions(&mut self) -> Vec<ClipboardAction> {
		let Some(state) = self.write.as_ref() else {
			return Vec::new();
		};
		let target = state.target;
		let allowed = self.policy.allows_write(target);
		let available = self.available[target.index()];
		let (app_name, password) = (state.app_name.clone(), state.password.clone());
		if let Some(state) = self.write.as_mut() {
			state.permission_pending = !allowed;
		}
		if !available {
			return vec![self.deny_write(ClipboardStatus::Enosys)];
		}
		if allowed {
			return Vec::new();
		}
		if app_name.is_empty() || password.is_empty() {
			return vec![self.deny_write(ClipboardStatus::Eperm)];
		}
		if self.granted(&password, GrantKind::Write) {
			if let Some(state) = self.write.as_mut() {
				state.permission_pending = false;
			}
			return Vec::new();
		}
		if self.banned(&password, GrantKind::Write) {
			return vec![self.deny_write(ClipboardStatus::Eperm)];
		}
		let token = self.next_token();
		if let Some(state) = self.write.as_mut() {
			state.ask_token = token;
		}
		vec![ClipboardAction::AskPermission(PermissionRequest {
			target,
			for_write: true,
			app_name,
			password,
			token,
		})]
	}

	/// Ends an OSC 5522 write: commits it when permission is settled,
	/// otherwise waits for the answer.
	fn finish_5522_write(&mut self) -> Vec<ClipboardAction> {
		let Some(mut state) = self.write.take() else {
			return Vec::new();
		};
		if state.permission_pending {
			state.commit_pending = true;
			self.write = Some(state);
			return Vec::new();
		}
		let reply = state.reply(ClipboardStatus::Done);
		let target = state.target;
		vec![
			ClipboardAction::Write { target, data: state.into_data() },
			ClipboardAction::Reply(reply),
		]
	}

	/// Handles a read request: policy first, then whether the selection exists,
	/// then the read itself.
	fn read_request_actions(&mut self, request: ReadRequest) -> Vec<ClipboardAction> {
		match self.policy.read_mode(request.target) {
			ReadMode::Deny => {
				tracing::debug!(reason = "policy", "clipboard read denied");
				vec![ClipboardAction::ReadAnswer(vec![request.error_reply(ClipboardStatus::Eperm)])]
			},
			ReadMode::Ask if !request.is_mime_list_request() => {
				if !request.password.is_empty() && !request.app_name.is_empty() {
					if self.granted(&request.password, GrantKind::Read) {
						return self.fulfill_read(request, true);
					}
					if self.banned(&request.password, GrantKind::Read) {
						tracing::debug!(reason = "permission banned", "clipboard read denied");
						return vec![ClipboardAction::ReadAnswer(vec![
							request.error_reply(ClipboardStatus::Eperm),
						])];
					}
				}
				if !self.asks.is_empty() {
					tracing::debug!(
						reason = "permission prompt already pending",
						"clipboard read denied"
					);
					// One prompt at a time, like kitty.
					return vec![ClipboardAction::ReadAnswer(vec![
						request.error_reply(ClipboardStatus::Eperm),
					])];
				}
				let token = self.next_token();
				let prompt = PermissionRequest {
					target: request.target,
					for_write: false,
					app_name: request.app_name.clone(),
					password: request.password.clone(),
					token,
				};
				self.asks.insert(token, request);
				vec![ClipboardAction::AskPermission(prompt)]
			},
			_ => self.fulfill_read(request, true),
		}
	}

	/// Answers a read the policy allowed (or the user just granted).
	fn fulfill_read(&self, request: ReadRequest, allowed: bool) -> Vec<ClipboardAction> {
		if !self.available(request.target) {
			tracing::debug!(reason = "unavailable target", "clipboard read denied");
			return vec![ClipboardAction::ReadAnswer(vec![
				request.error_reply(ClipboardStatus::Enosys),
			])];
		}
		if !allowed {
			tracing::debug!(reason = "user permission", "clipboard read denied");
			return vec![ClipboardAction::ReadAnswer(vec![
				request.error_reply(ClipboardStatus::Eperm),
			])];
		}
		vec![ClipboardAction::Read(request)]
	}

	/// Answers a permission prompt: the request proceeds or fails accordingly,
	/// and "always"/"ban" are remembered for the password.
	pub(crate) fn resolve_permission(
		&mut self,
		request: &PermissionRequest,
		answer: PermissionAnswer,
	) -> Vec<ClipboardAction> {
		let granted = matches!(answer, PermissionAnswer::Allow | PermissionAnswer::Always);
		if !request.password.is_empty() {
			match answer {
				PermissionAnswer::Always => {
					let grant = self.grants.entry(request.password.clone()).or_default();
					if request.for_write {
						grant.write = true;
					} else {
						grant.read = true;
					}
				},
				PermissionAnswer::Ban => {
					let grant = self.grants.entry(request.password.clone()).or_default();
					if request.for_write {
						grant.write_ban = true;
					} else {
						grant.read_ban = true;
					}
				},
				_ => (),
			}
		}
		if request.for_write {
			if self
				.write
				.as_ref()
				.is_none_or(|state| state.ask_token != request.token)
			{
				return Vec::new();
			}
			if !granted {
				return vec![self.deny_write(ClipboardStatus::Eperm)];
			}
			let commit = match self.write.as_mut() {
				Some(state) => {
					state.permission_pending = false;
					state.ask_token = 0;
					state.commit_pending
				},
				None => false,
			};
			return if commit {
				self.finish_5522_write()
			} else {
				Vec::new()
			};
		}
		let Some(read) = self.asks.remove(&request.token) else {
			return Vec::new();
		};
		self.fulfill_read(read, granted)
	}

	/// Whether the program has yet to read a paste it was told of.
	pub(crate) const fn paste_unread(&self) -> bool {
		!self.pastes.is_empty()
	}

	/// The unsolicited paste event: while mode 5522 is set the terminal tells
	/// the program which MIME types the paste holds and keeps `data` for it.
	/// `one_time_password` must be freshly random; the first read using it
	/// receives `data` without a prompt.
	pub(crate) fn paste_event(
		&mut self,
		target: ClipboardTarget,
		data: Vec<(String, Vec<u8>)>,
		one_time_password: &str,
	) -> Vec<Vec<u8>> {
		let request = ReadRequest {
			target,
			mimes: vec![".".to_owned()],
			protocol: Protocol::Osc5522,
			id: String::new(),
			app_name: "Paste event".to_owned(),
			password: String::new(),
			otp: one_time_password.to_owned(),
		};
		if !self.available(target) {
			return vec![request.error_reply(ClipboardStatus::Enosys)];
		}
		let mime_types: Vec<String> = data.iter().map(|(mime, _)| mime.clone()).collect();
		if self.pastes.len() == HELD_PASTES {
			self.pastes.pop_front();
		}
		self
			.pastes
			.push_back(Paste { password: one_time_password.to_owned(), target, data });
		vec![
			request.status_reply(ClipboardStatus::Ok),
			request.mime_list_reply(&mime_types),
			request.done_reply(),
		]
	}

	/// A fresh prompt token.
	const fn next_token(&mut self) -> u64 {
		let token = self.next_token;
		self.next_token = self.next_token.wrapping_add(1);
		token
	}

	/// Whether the user always allows this kind of request for `password`.
	fn granted(&self, password: &str, kind: GrantKind) -> bool {
		let Some(grant) = self.grants.get(password) else {
			return false;
		};
		match kind {
			GrantKind::Read => grant.read,
			GrantKind::Write => grant.write,
		}
	}

	/// Whether `password` was banned for this kind of request.
	fn banned(&self, password: &str, kind: GrantKind) -> bool {
		let Some(grant) = self.grants.get(password) else {
			return false;
		};
		match kind {
			GrantKind::Read => grant.read_ban,
			GrantKind::Write => grant.write_ban,
		}
	}
}

/// The answer to a read of a held paste: `OK`, the data of each requested
/// type the paste holds (others are skipped, as in kitty), `DONE`.
fn paste_reply(request: &ReadRequest, data: &[(String, Vec<u8>)]) -> Vec<ClipboardAction> {
	let mut replies = vec![request.status_reply(ClipboardStatus::Ok)];
	for mime in &request.mimes {
		if let Some((_, bytes)) = data.iter().find(|(m, _)| m == mime) {
			replies.extend(request.data_replies(mime, bytes));
		}
	}
	replies.push(request.done_reply());
	vec![ClipboardAction::ReadAnswer(replies)]
}

/// Which side of a password grant is being used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GrantKind {
	Read,
	Write,
}

/// The OSC 5522 metadata section, with the base64-encoded values (`mime`,
/// `name`, `pw`) already decoded.
#[derive(Debug)]
struct Metadata(Vec<(String, String)>);

impl Metadata {
	/// Parses `key=value` pairs; `None` when a pair has no `=` or a value that
	/// must be base64 is not.
	fn parse(data: &[u8]) -> Option<Self> {
		let text = String::from_utf8_lossy(data);
		let mut pairs = Vec::new();
		for record in text.split(':') {
			let (key, value) = record.split_once('=')?;
			let value = if matches!(key, "mime" | "name" | "pw") {
				String::from_utf8(decode_python(value.as_bytes())?).ok()?
			} else {
				value.to_owned()
			};
			pairs.push((key.to_owned(), value));
		}
		Some(Self(pairs))
	}

	/// The value of `key`, or `""`.
	fn get(&self, key: &str) -> &str {
		self.0.iter().find(|(k, _)| k == key).map_or("", |(_, v)| v)
	}

	/// The selection the request targets: `loc=primary` means the primary
	/// selection, anything else the clipboard.
	fn target(&self) -> ClipboardTarget {
		if self.get("loc") == "primary" {
			ClipboardTarget::PrimarySelection
		} else {
			ClipboardTarget::Clipboard
		}
	}
}

/// Splits `data` at the first `sep`; the second half is empty when there is
/// none.
fn split_once(data: &[u8], sep: u8) -> (&[u8], &[u8]) {
	match data.iter().position(|&c| c == sep) {
		Some(at) => (&data[..at], &data[at + 1..]),
		None => (data, &[]),
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	/// A clipboard with kitty's default policy.
	fn clipboard() -> Clipboard {
		Clipboard::new(ClipboardPolicy::default())
	}

	/// The write action's data as `mime → bytes`, for easy assertions.
	fn written(actions: &[ClipboardAction]) -> Vec<(String, Vec<u8>)> {
		actions
			.iter()
			.find_map(|a| match a {
				ClipboardAction::Write { data, .. } => Some(data.clone()),
				_ => None,
			})
			.expect("no write action")
	}

	#[test]
	fn osc52_write_and_query() {
		let mut c = clipboard();
		// `OSC 52 ; c ; aGVsbG8= ST`
		let actions = c.osc52(b"52;c;aGVsbG8=", false);
		assert_eq!(actions.len(), 1);
		assert!(matches!(&actions[0], ClipboardAction::Write {
			target: ClipboardTarget::Clipboard,
			..
		}));
		assert_eq!(written(&actions), vec![("text/plain".to_owned(), b"hello".to_vec())]);
		// The `s` alias also means the clipboard; `p` means the primary.
		let actions = c.osc52(b"52;sp;aGk=", false);
		assert_eq!(written(&actions), vec![("text/plain".to_owned(), b"hi".to_vec())]);
		// Both targets in one code, in canonical order.
		let actions = c.osc52(b"52;cp;aGk=", false);
		let targets: Vec<_> = actions
			.iter()
			.filter_map(|a| match a {
				ClipboardAction::Write { target, .. } => Some(*target),
				_ => None,
			})
			.collect();
		assert_eq!(targets, vec![ClipboardTarget::Clipboard, ClipboardTarget::PrimarySelection]);
		// An empty payload clears the clipboard.
		let actions = c.osc52(b"52;c;", false);
		assert_eq!(written(&actions), vec![("text/plain".to_owned(), Vec::new())]);
		// The xterm cut buffer digits are ignored, and with no target left
		// nothing happens.
		assert!(c.osc52(b"52;3;aGk=", false).is_empty());
		// A query is a read request, not a write; kitty's default policy asks
		// the user before answering it.
		let actions = c.osc52(b"52;c;?", false);
		let [ClipboardAction::AskPermission(prompt)] = actions.as_slice() else {
			panic!("expected a permission prompt, got {actions:?}");
		};
		assert_eq!(prompt.target, ClipboardTarget::Clipboard);
		assert!(!prompt.for_write);
		// Once the policy allows reading, the embedder gets the read request.
		let mut c = Clipboard::new(ClipboardPolicy {
			read_clipboard: true,
			read_clipboard_ask: false,
			..ClipboardPolicy::default()
		});
		assert_eq!(c.osc52(b"52;c;?", false), vec![ClipboardAction::Read(ReadRequest::text(
			ClipboardTarget::Clipboard
		))]);
	}

	#[test]
	fn osc52_chunked_payload_assembles_then_finishes() {
		let mut c = clipboard();
		// Kitty's overflow handling re-prefixes continuation chunks, so they
		// arrive as `52;;<rest>`: the empty where field continues the write.
		assert!(c.osc52(b"52;c;aGVs", true).is_empty());
		let actions = c.osc52(b"52;;bG8=", false);
		assert_eq!(written(&actions), vec![("text/plain".to_owned(), b"hello".to_vec())]);
	}

	#[test]
	fn osc52_write_refused_by_policy_is_silent() {
		let mut c =
			Clipboard::new(ClipboardPolicy { write_clipboard: false, ..ClipboardPolicy::default() });
		assert!(c.osc52(b"52;c;aGk=", false).is_empty());
		// The primary selection is still allowed.
		assert_eq!(written(&c.osc52(b"52;p;aGk=", false)), vec![(
			"text/plain".to_owned(),
			b"hi".to_vec()
		)]);
	}

	#[test]
	fn osc52_read_refused_by_policy_gets_an_empty_text_reply() {
		let mut c = Clipboard::new(ClipboardPolicy {
			read_clipboard_ask: false,
			read_primary_ask: false,
			..ClipboardPolicy::default()
		});
		assert_eq!(c.osc52(b"52;c;?", false), vec![ClipboardAction::ReadAnswer(vec![
			b"52;c;".to_vec()
		])]);
		assert_eq!(c.osc52(b"52;p;?", false), vec![ClipboardAction::ReadAnswer(vec![
			b"52;p;".to_vec()
		])]);
		// The primary selection does not exist: same empty reply, since OSC 52
		// cannot report the error.
		let mut c = clipboard();
		c.set_policy(ClipboardPolicy {
			read_clipboard: true,
			read_clipboard_ask: false,
			..ClipboardPolicy::default()
		});
		c.set_available(ClipboardTarget::Clipboard, false);
		assert_eq!(c.osc52(b"52;c;?", false), vec![ClipboardAction::ReadAnswer(vec![
			b"52;c;".to_vec()
		])]);
	}

	#[test]
	fn osc52_reply_format() {
		assert_eq!(osc52_reply(ClipboardTarget::Clipboard, b"hello"), b"52;c;aGVsbG8=");
		assert_eq!(osc52_reply(ClipboardTarget::PrimarySelection, b""), b"52;p;");
		assert_eq!(osc52_reply(ClipboardTarget::Clipboard, "héllo".as_bytes()), b"52;c;aMOpbGxv");
	}

	#[test]
	fn osc5522_write_assembles_mime_types_and_reports_done() {
		let mut c = clipboard();
		assert!(c.osc5522(b"5522;type=write").is_empty());
		assert!(
			c.osc5522(b"5522;type=wdata:mime=dGV4dC9wbGFpbg==;aGVs")
				.is_empty()
		);
		assert!(
			c.osc5522(b"5522;type=wdata:mime=dGV4dC9wbGFpbg==;bG8=")
				.is_empty()
		);
		let actions = c.osc5522(b"5522;type=wdata");
		assert_eq!(written(&actions), vec![("text/plain".to_owned(), b"hello".to_vec())]);
		assert_eq!(actions[1], ClipboardAction::Reply(b"5522;type=write:status=DONE".to_vec()));
	}

	#[test]
	fn osc5522_write_with_primary_location_and_id() {
		let mut c = clipboard();
		assert!(c.osc5522(b"5522;type=write:loc=primary:id=abc+").is_empty());
		assert!(
			c.osc5522(b"5522;type=wdata:mime=dGV4dC9wbGFpbg==;aGk=")
				.is_empty()
		);
		let actions = c.osc5522(b"5522;type=wdata");
		assert_eq!(
			actions[1],
			ClipboardAction::Reply(b"5522;type=write:status=DONE:id=abc+".to_vec())
		);
		assert!(matches!(&actions[0], ClipboardAction::Write {
			target: ClipboardTarget::PrimarySelection,
			..
		}));
	}

	#[test]
	fn osc5522_aliases_share_the_data() {
		let mut c = clipboard();
		assert!(c.osc5522(b"5522;type=write").is_empty());
		assert!(
			c.osc5522(b"5522;type=wdata:mime=dGV4dC9wbGFpbg==;aGk=")
				.is_empty()
		);
		assert!(
			c.osc5522(b"5522;type=walias:mime=dGV4dC9wbGFpbg==;dGV4dC9odG1s")
				.is_empty()
		);
		let actions = c.osc5522(b"5522;type=wdata");
		assert_eq!(written(&actions), vec![
			("text/plain".to_owned(), b"hi".to_vec()),
			("text/html".to_owned(), b"hi".to_vec()),
		]);
	}

	#[test]
	fn osc5522_write_to_missing_selection_is_enosys() {
		let mut c = clipboard();
		c.set_available(ClipboardTarget::PrimarySelection, false);
		let actions = c.osc5522(b"5522;type=write:loc=primary");
		assert_eq!(actions, vec![ClipboardAction::Reply(b"5522;type=write:status=ENOSYS".to_vec())]);
		// The write is dropped: a later end-of-data packet does nothing.
		assert!(c.osc5522(b"5522;type=wdata").is_empty());
	}

	#[test]
	fn osc5522_write_denied_without_password_is_eperm() {
		let mut c =
			Clipboard::new(ClipboardPolicy { write_clipboard: false, ..ClipboardPolicy::default() });
		assert_eq!(c.osc5522(b"5522;type=write"), vec![ClipboardAction::Reply(
			b"5522;type=write:status=EPERM".to_vec()
		)]);
	}

	#[test]
	fn osc5522_write_asks_with_a_password_and_waits_for_the_data() {
		let mut c =
			Clipboard::new(ClipboardPolicy { write_clipboard: false, ..ClipboardPolicy::default() });
		let actions = c.osc5522(b"5522;type=write:pw=cHc=:name=RWRpdG9y");
		let [ClipboardAction::AskPermission(prompt)] = actions.as_slice() else {
			panic!("expected a permission prompt, got {actions:?}");
		};
		assert!(prompt.for_write);
		assert_eq!(prompt.app_name, "Editor");
		assert_eq!(prompt.password, "pw");
		// Data arrives while the user is deciding.
		assert!(
			c.osc5522(b"5522;type=wdata:mime=dGV4dC9wbGFpbg==;aGk=")
				.is_empty()
		);
		assert!(c.osc5522(b"5522;type=wdata").is_empty());
		// Granting commits the write and reports success.
		let actions = c.resolve_permission(prompt, PermissionAnswer::Always);
		assert_eq!(written(&actions), vec![("text/plain".to_owned(), b"hi".to_vec())]);
		assert_eq!(actions[1], ClipboardAction::Reply(b"5522;type=write:status=DONE".to_vec()));
		// The grant is remembered for the password.
		assert!(
			c.osc5522(b"5522;type=write:pw=cHc=:name=RWRpdG9y")
				.is_empty()
		);
	}

	#[test]
	fn osc5522_write_permission_denied_is_eperm() {
		let mut c =
			Clipboard::new(ClipboardPolicy { write_clipboard: false, ..ClipboardPolicy::default() });
		let actions = c.osc5522(b"5522;type=write:pw=cHc=:name=RWRpdG9y");
		let [ClipboardAction::AskPermission(prompt)] = actions.as_slice() else {
			panic!("expected a permission prompt, got {actions:?}");
		};
		assert_eq!(c.resolve_permission(prompt, PermissionAnswer::Deny), vec![
			ClipboardAction::Reply(b"5522;type=write:status=EPERM".to_vec())
		]);
		// A "ban" answer refuses the next request without prompting.
		let mut c =
			Clipboard::new(ClipboardPolicy { write_clipboard: false, ..ClipboardPolicy::default() });
		let actions = c.osc5522(b"5522;type=write:pw=cHc=:name=RWRpdG9y");
		let [ClipboardAction::AskPermission(prompt)] = actions.as_slice() else {
			panic!("expected a permission prompt, got {actions:?}");
		};
		c.resolve_permission(prompt, PermissionAnswer::Ban);
		assert_eq!(c.osc5522(b"5522;type=write:pw=cHc=:name=RWRpdG9y"), vec![
			ClipboardAction::Reply(b"5522;type=write:status=EPERM".to_vec())
		]);
	}

	#[test]
	fn osc5522_write_granted_data_arrives_after_the_answer() {
		let mut c =
			Clipboard::new(ClipboardPolicy { write_clipboard: false, ..ClipboardPolicy::default() });
		let actions = c.osc5522(b"5522;type=write:pw=cHc=:name=RWRpdG9y");
		let [ClipboardAction::AskPermission(prompt)] = actions.as_slice() else {
			panic!("expected a permission prompt, got {actions:?}");
		};
		// Granting before the data arrives does not report anything yet.
		assert!(
			c.resolve_permission(prompt, PermissionAnswer::Allow)
				.is_empty()
		);
		assert!(
			c.osc5522(b"5522;type=wdata:mime=dGV4dC9wbGFpbg==;aGk=")
				.is_empty()
		);
		let actions = c.osc5522(b"5522;type=wdata");
		assert_eq!(written(&actions), vec![("text/plain".to_owned(), b"hi".to_vec())]);
		// A one-off "allow" is not remembered.
		assert!(matches!(
			c.osc5522(b"5522;type=write:pw=cHc=:name=RWRpdG9y")
				.as_slice(),
			[ClipboardAction::AskPermission(_)]
		));
	}

	#[test]
	fn osc5522_read_replies_and_chunks() {
		let mut c = clipboard();
		// The default policy asks before reading.
		let actions = c.osc5522(b"5522;type=read;dGV4dC9wbGFpbg==");
		let [ClipboardAction::AskPermission(prompt)] = actions.as_slice() else {
			panic!("expected a permission prompt, got {actions:?}");
		};
		assert!(!prompt.for_write);
		let actions = c.resolve_permission(prompt, PermissionAnswer::Allow);
		let Some(ClipboardAction::Read(request)) = actions.first() else {
			panic!("expected a read request, got {actions:?}");
		};
		assert_eq!(request.mimes, vec!["text/plain".to_owned()]);
		assert_eq!(request.status_reply(ClipboardStatus::Ok), b"5522;type=read:status=OK");
		assert_eq!(
			request.data_reply("text/plain", b"hi"),
			b"5522;type=read:status=DATA:mime=dGV4dC9wbGFpbg==;aGk="
		);
		assert_eq!(request.done_reply(), b"5522;type=read:status=DONE");
		// 4096-byte chunks, sequential.
		let data = vec![b'x'; 5000];
		let replies = request.data_replies("text/plain", &data);
		assert_eq!(replies.len(), 2);
		let mut decoded = Vec::new();
		for reply in &replies {
			let payload = reply.rsplit(|&c| c == b';').next().unwrap();
			decoded.extend(decode_python(payload).unwrap());
		}
		assert_eq!(decoded, data);
	}

	#[test]
	fn osc5522_read_with_primary_and_id_and_mime_list() {
		let mut c = Clipboard::new(ClipboardPolicy {
			read_clipboard: true,
			read_clipboard_ask: false,
			read_primary: true,
			read_primary_ask: false,
			..ClipboardPolicy::default()
		});
		let actions = c.osc5522(b"5522;type=read:loc=primary:id=a1;Lg==");
		let Some(ClipboardAction::Read(request)) = actions.first() else {
			panic!("expected a read request, got {actions:?}");
		};
		assert_eq!(request.target, ClipboardTarget::PrimarySelection);
		assert_eq!(request.id, "a1");
		assert_eq!(request.mimes, vec![".".to_owned()]);
		assert_eq!(
			request.status_reply(ClipboardStatus::Ok),
			b"5522;type=read:status=OK:loc=primary:id=a1"
		);
		assert_eq!(request.mime_list_reply(&["text/plain".to_owned(), "image/png".to_owned()]), {
			let mut want = b"5522;type=read:status=DATA:id=a1:mime=Lg==;".to_vec();
			want.extend_from_slice(&STANDARD.encode(b"text/plain image/png\n").into_bytes());
			want
		});
		// Empty list: the packet still goes out, without a payload.
		assert_eq!(request.mime_list_reply(&[]), b"5522;type=read:status=DATA:id=a1:mime=Lg==");
	}

	#[test]
	fn osc5522_read_errors() {
		let mut c = Clipboard::new(ClipboardPolicy {
			read_clipboard: true,
			read_clipboard_ask: false,
			..ClipboardPolicy::default()
		});
		c.set_available(ClipboardTarget::Clipboard, false);
		assert_eq!(c.osc5522(b"5522;type=read;dGV4dC9wbGFpbg=="), vec![ClipboardAction::ReadAnswer(
			vec![b"5522;type=read:status=ENOSYS".to_vec()]
		)]);
		let mut c = Clipboard::new(ClipboardPolicy {
			read_clipboard: false,
			read_clipboard_ask: false,
			..ClipboardPolicy::default()
		});
		assert_eq!(c.osc5522(b"5522;type=read;dGV4dC9wbGFpbg=="), vec![ClipboardAction::ReadAnswer(
			vec![b"5522;type=read:status=EPERM".to_vec()]
		)]);
		// Malformed metadata or payloads are ignored entirely.
		let mut c = clipboard();
		assert!(c.osc5522(b"5522;type").is_empty());
		assert!(c.osc5522(b"5522;type=read;A").is_empty());
		assert!(c.osc5522(b"5522;type=write:mime=A").is_empty());
	}

	#[test]
	fn osc5522_mime_list_read_never_prompts() {
		let mut c = clipboard();
		assert!(matches!(c.osc5522(b"5522;type=read;Lg==").as_slice(), [ClipboardAction::Read(_)]));
	}

	#[test]
	fn paste_event_reports_the_mime_types_with_a_one_time_password() {
		let mut c = clipboard();
		let data =
			vec![("text/plain".to_owned(), b"hi".to_vec()), ("image/png".to_owned(), Vec::new())];
		let packets = c.paste_event(ClipboardTarget::Clipboard, data, "secret");
		assert_eq!(packets.len(), 3);
		assert_eq!(packets[0], b"5522;type=read:status=OK:pw=c2VjcmV0");
		assert_eq!(packets[2], b"5522;type=read:status=DONE:pw=c2VjcmV0");
		let mut want = b"5522;type=read:status=DATA:mime=Lg==:pw=c2VjcmV0;".to_vec();
		want.extend_from_slice(&STANDARD.encode(b"text/plain image/png\n").into_bytes());
		assert_eq!(packets[1], want);
		// The password reads the paste exactly once, without a prompt; like
		// kitty, it is only honored when a human readable name comes with it.
		let read = b"5522;type=read:pw=c2VjcmV0:name=UGFzdGUgZXZlbnQ=;dGV4dC9wbGFpbg==";
		assert_eq!(c.osc5522(read), vec![ClipboardAction::ReadAnswer(vec![
			b"5522;type=read:status=OK".to_vec(),
			b"5522;type=read:status=DATA:mime=dGV4dC9wbGFpbg==;aGk=".to_vec(),
			b"5522;type=read:status=DONE".to_vec(),
		])]);
		// Spent: the next read asks, and while that prompt is open further
		// reads are refused (kitty allows one prompt at a time).
		let actions = c.osc5522(read);
		let [ClipboardAction::AskPermission(prompt)] = actions.as_slice() else {
			panic!("expected a permission prompt, got {actions:?}");
		};
		assert_eq!(c.osc5522(read), vec![ClipboardAction::ReadAnswer(vec![
			b"5522;type=read:status=EPERM".to_vec()
		])]);
		c.resolve_permission(prompt, PermissionAnswer::Allow);
		// Without a name the password is meaningless, so it asks again.
		let actions = c.osc5522(b"5522;type=read:pw=c2VjcmV0;dGV4dC9wbGFpbg==");
		assert!(matches!(actions.as_slice(), [ClipboardAction::AskPermission(_)]), "{actions:?}");
	}

	#[test]
	fn policy_option_string() {
		let p =
			ClipboardPolicy::from_option_string("write-primary read-primary-ask no-append whatever");
		assert!(p.write_primary && p.read_primary_ask && p.no_append);
		assert!(!p.write_clipboard && !p.read_clipboard && !p.read_clipboard_ask && !p.read_primary);
		// The ask flag wins when both are present, as in kitty.
		let p = ClipboardPolicy::from_option_string("read-clipboard read-clipboard-ask");
		assert_eq!(p.read_mode(ClipboardTarget::Clipboard), ReadMode::Ask);
		let p = ClipboardPolicy::from_option_string("read-clipboard");
		assert_eq!(p.read_mode(ClipboardTarget::Clipboard), ReadMode::Allow);
		let p = ClipboardPolicy::from_option_string("");
		assert_eq!(p.read_mode(ClipboardTarget::Clipboard), ReadMode::Deny);
		// kitty's default.
		let p = ClipboardPolicy::default();
		assert_eq!(p.read_mode(ClipboardTarget::Clipboard), ReadMode::Ask);
		assert_eq!(p.read_mode(ClipboardTarget::PrimarySelection), ReadMode::Ask);
		assert!(
			p.allows_write(ClipboardTarget::Clipboard)
				&& p.allows_write(ClipboardTarget::PrimarySelection)
		);
	}

	#[test]
	fn reset_drops_in_flight_writes() {
		let mut c = clipboard();
		assert!(c.osc52(b"52;c;aGVs", true).is_empty());
		c.reset();
		// Nothing is left to append the rest of the payload to, so the
		// continuation chunk is written on its own.
		let actions = c.osc52(b"52;;bG8=", false);
		assert_eq!(written(&actions), vec![("text/plain".to_owned(), b"lo".to_vec())]);
	}
}
