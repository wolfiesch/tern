//! The methods an embedder calls to answer what the program asked (notify the
//! user, read or write a selection, permit a file transfer, …) and the entry
//! points for what only the embedder can observe (the OS side of drag and
//! drop, a paste).
//!
//! The matching program-facing state changes arrive as [`Event`]s from
//! [`Screen::take_events`]; answers made here queue escape codes in the
//! pending replies of [`Screen::take_replies`].

use std::path::PathBuf;

use super::Screen;
use crate::{
	clipboard::{
		ClipboardPolicy, ClipboardTarget, PermissionAnswer, PermissionRequest, ReadRequest,
	},
	dnd::{DragData, DragNotify, DropOffer, Errno, FsObject},
	notify::{Notification, NotifySupport},
};

impl Screen {
	/// Tells the notification module what the platform can do (whether a body
	/// or buttons can be shown, whether closing is reported), which decides
	/// the answers to `OSC 99`'s capability queries. Full support is assumed
	/// until this is called, and it is what `Notifications` resets to.
	pub const fn set_notify_support(&mut self, support: NotifySupport) {
		self.host.notify_support = support;
		self.host.notifications.set_support(support);
	}

	/// The notification capabilities currently advertised to programs.
	#[must_use]
	pub const fn notify_support(&self) -> NotifySupport {
		self.host.notify_support
	}

	/// The user activated `notification`: if it asked to be told (the `a`
	/// `report` action), the program's reply — with the button that was
	/// pressed, if any — is queued.
	pub fn notification_activated(&mut self, notification: &Notification, button: Option<u8>) {
		if let Some(bytes) = self
			.host
			.notifications
			.activation_reply(notification, button)
		{
			self.push_reply(false, &bytes);
		}
	}

	/// A displayed `notification` went away without the program asking
	/// (clicked, dismissed, expired, closed by the OS): the close report it
	/// asked for is queued. `untracked` says the platform cannot report
	/// closes at all, which the program is told.
	///
	/// Call this for every notification that disappears; the module cannot
	/// see the platform's notifications.
	pub fn notification_closed(&mut self, notification: &Notification, untracked: bool) {
		if let Some(bytes) = self.host.notifications.closed(notification, untracked) {
			self.push_reply(false, &bytes);
		}
	}

	/// Records whether a selection exists on this platform (`clipboard_control`
	/// only touches what exists; the primary selection is missing on some
	/// systems).
	pub const fn set_clipboard_available(&mut self, target: ClipboardTarget, available: bool) {
		self.host.clipboard.set_available(target, available);
	}

	/// Whether a selection exists on this platform.
	#[must_use]
	pub const fn clipboard_available(&self, target: ClipboardTarget) -> bool {
		self.host.clipboard.available(target)
	}

	/// Replaces the clipboard policy (a config reload); in-flight requests
	/// keep the policy they started under.
	pub const fn set_clipboard_policy(&mut self, policy: ClipboardPolicy) {
		self.host.clipboard.set_policy(policy);
	}

	/// Whether OSC 8 hyperlinks are honored from now on (`allow_hyperlinks`,
	/// a config reload); cells already linked keep their links.
	pub const fn set_allow_hyperlinks(&mut self, allow: bool) {
		self.config.allow_hyperlinks = allow;
	}

	/// Answers an [`Event::ClipboardRead`] with the data found on the
	/// selection: `data` is the content of the selected MIME type `mime` (for
	/// OSC 52 always the text). An empty `data` is a real, empty selection;
	/// use [`Screen::clipboard_read_unavailable`] for a missing one.
	///
	/// This is the whole answer for one MIME type (`OK`, the data, `DONE`, as
	/// kitty frames it); a request naming several MIME types answers with
	/// [`Screen::clipboard_read_begin`], one [`Screen::clipboard_read_data`]
	/// per type, then [`Screen::clipboard_read_end`].
	pub fn clipboard_read(&mut self, request: &ReadRequest, mime: &str, data: &[u8]) {
		self.clipboard_read_begin(request);
		self.clipboard_read_data(request, mime, data);
		self.clipboard_read_end(request);
	}

	/// Starts an OSC 5522 read answer (`status=OK`); nothing for OSC 52,
	/// whose answer is a single text packet.
	pub fn clipboard_read_begin(&mut self, request: &ReadRequest) {
		if request.protocol == crate::clipboard::Protocol::Osc5522 {
			let reply = request.status_reply(crate::clipboard::ClipboardStatus::Ok);
			self.push_read_answer(false, &reply);
		}
	}

	/// Sends the data of one MIME type: for OSC 5522 the `status=DATA`
	/// packets (4096 bytes at a time), for OSC 52 the whole base64 text
	/// reply. An unavailable MIME type is skipped, as in kitty.
	pub fn clipboard_read_data(&mut self, request: &ReadRequest, mime: &str, data: &[u8]) {
		let replies = match request.protocol {
			crate::clipboard::Protocol::Osc52 => {
				vec![crate::clipboard::osc52_reply(request.target, data)]
			},
			crate::clipboard::Protocol::Osc5522 => request.data_replies(mime, data),
		};
		for payload in replies {
			self.push_read_answer(false, &payload);
		}
	}

	/// Ends an OSC 5522 read answer (`status=DONE`); nothing for OSC 52.
	pub fn clipboard_read_end(&mut self, request: &ReadRequest) {
		if request.protocol == crate::clipboard::Protocol::Osc5522 {
			let reply = request.done_reply();
			self.push_read_answer(false, &reply);
		}
	}

	/// Answers an [`Event::ClipboardRead`] that asked only for the list of
	/// available MIME types (`mimes == ["."]`) with that list, most preferred
	/// first.
	pub fn clipboard_read_mime_list(&mut self, request: &ReadRequest, mimes: &[String]) {
		self.clipboard_read_begin(request);
		let reply = request.mime_list_reply(mimes);
		self.push_read_answer(false, &reply);
		self.clipboard_read_end(request);
	}

	/// Answers an [`Event::ClipboardRead`] with the requested selection
	/// missing (`ENOSYS`, or the empty OSC 52 text).
	pub fn clipboard_read_unavailable(&mut self, request: &ReadRequest) {
		let reply = request.error_reply(crate::clipboard::ClipboardStatus::Enosys);
		self.push_read_answer(false, &reply);
	}

	/// Answers an [`Event::ClipboardRead`] the user refused (`EPERM`, or the
	/// empty OSC 52 text, which cannot report a refusal).
	pub fn clipboard_read_denied(&mut self, request: &ReadRequest) {
		let reply = request.error_reply(crate::clipboard::ClipboardStatus::Eperm);
		self.push_read_answer(false, &reply);
	}

	/// Answers an [`Event::ClipboardPermission`]: the program is told whether
	/// it may proceed, and `Always`/`Ban` remember the answer's password for
	/// the rest of the session.
	pub fn resolve_clipboard_permission(
		&mut self,
		request: &PermissionRequest,
		answer: PermissionAnswer,
	) {
		let actions = self.host.clipboard.resolve_permission(request, answer);
		self.handle_clipboard_actions(actions, false);
	}

	/// The mode-5522 paste event: called when the user pastes while the
	/// program enabled `CSI ? 5522 h` (see [`Screen::paste_events`]) instead
	/// of sending the text.
	///
	/// `data` is what the paste offers, MIME type → bytes, most preferred
	/// first, and `one_time_password` must be random: the screen holds `data`
	/// and answers the program's follow-up `OSC 5522` read carrying the
	/// password itself, without a permission prompt or an
	/// [`Event::ClipboardRead`]. Returns the complete escape codes to write to
	/// the pty, in order.
	pub fn paste_event(
		&mut self,
		target: ClipboardTarget,
		data: Vec<(String, Vec<u8>)>,
		one_time_password: &str,
	) -> Vec<Vec<u8>> {
		self
			.host
			.clipboard
			.paste_event(target, data, one_time_password)
			.into_iter()
			.map(|payload| super::osc::frame_reply(false, &payload))
			.collect()
	}

	/// Whether the program has yet to read a paste [`Screen::paste_event`]
	/// told it of.
	#[must_use]
	pub fn paste_unread(&self) -> bool {
		self.host.clipboard.paste_unread()
	}

	/// Whether the program accepts drops (`OSC 72` `t=a`): the embedder only
	/// needs to register the window as a drop target while this holds.
	#[must_use]
	pub const fn wants_drops(&self) -> bool {
		self.host.dnd.wants_drops()
	}

	/// Whether the program offers drags (`t=o:x=1`): a mouse drag in the
	/// window should become [`Screen::drag_gesture`] rather than a selection.
	#[must_use]
	pub const fn can_offer_drags(&self) -> bool {
		self.host.dnd.can_offer_drags()
	}

	/// The MIME types of an OS drop offer the program accepted, most
	/// preferred first, for the embedder's drop-status reply to the OS.
	#[must_use]
	pub fn accepted_mimes_in_order(&self, offered: &[String]) -> Vec<String> {
		self.host.dnd.accepted_mimes_in_order(offered)
	}

	/// Sets the hashed machine id (no `1:` prefix) used to tell a client on
	/// this machine from a remote one in the drag-and-drop protocol. The
	/// embedder computes it (it needs an HMAC); until it is set every client
	/// that sends one is treated as remote.
	pub fn set_local_machine_id(&mut self, id: &[u8]) {
		self.host.dnd.set_local_machine_id(id);
	}

	/// Reports an OS drag entering the window at `cell`/`pixels` with the
	/// offered data; only the focused window under the cursor should report
	/// it, and only a program that opted in (`t=a`) receives it.
	pub fn drag_enter(&mut self, cell: (i32, i32), pixels: (i32, i32), offer: &DropOffer) {
		let actions = self.host.dnd.drag_enter(cell, pixels, offer);
		self.handle_dnd_actions(actions);
	}

	/// Reports an OS drag moving within the window (same call as
	/// [`Screen::drag_enter`]; a move outside then inside starts a new drag).
	pub fn drag_move(&mut self, cell: (i32, i32), pixels: (i32, i32), offer: &DropOffer) {
		let actions = self.host.dnd.drag_move(cell, pixels, offer);
		self.handle_dnd_actions(actions);
	}

	/// Reports the drop of the drag on the window.
	pub fn drop(&mut self, cell: (i32, i32), pixels: (i32, i32), offer: &DropOffer) {
		let actions = self.host.dnd.drop(cell, pixels, offer);
		self.handle_dnd_actions(actions);
	}

	/// Reports that the drag left the window.
	pub fn drag_leave(&mut self) {
		let actions = self.host.dnd.drag_leave();
		self.handle_dnd_actions(actions);
	}

	/// Answers an [`Event::Dnd`] `FetchDropData`: the data of the MIME type
	/// the program asked for, or the OS error.
	pub fn drop_data(&mut self, result: Result<Vec<u8>, Errno>) {
		let actions = self.host.dnd.drop_data(result);
		self.handle_dnd_actions(actions);
	}

	/// Answers an [`Event::Dnd`] `ReadPath`: what the embedder found at the
	/// path, or the OS error.
	pub fn path_data(&mut self, result: Result<FsObject, Errno>) {
		let actions = self.host.dnd.path_data(result);
		self.handle_dnd_actions(actions);
	}

	/// The user started the drag gesture in the window; no-op unless the
	/// program offered drags.
	pub fn drag_gesture(&mut self, cell: (i32, i32), pixels: (i32, i32)) {
		let actions = self.host.dnd.drag_gesture(cell, pixels);
		self.handle_dnd_actions(actions);
	}

	/// Reports whether the OS drag an [`Event::Dnd`] `StartDrag` asked for
	/// started.
	pub fn drag_started(&mut self, result: Result<(), Errno>) {
		let actions = self.host.dnd.drag_started(result);
		self.handle_dnd_actions(actions);
	}

	/// The next slice of data the OS asked for while it drags data out of
	/// this window; call it again while it returns [`DragData::Available`].
	pub fn drag_data(&mut self, mime: &str) -> DragData {
		let (actions, data) = self.host.dnd.drag_data(mime);
		self.handle_dnd_actions(actions);
		data
	}

	/// Reports a status change of an OS drag out of this window (the target
	/// accepted the drag, changed operation, dropped it, or it finished).
	pub fn drag_notify(&mut self, event: DragNotify) {
		let actions = self.host.dnd.drag_notify(event);
		self.handle_dnd_actions(actions);
	}

	/// Reports that the OS drag out of this window ended.
	pub fn drag_finished(&mut self, canceled: bool) {
		let actions = self.host.dnd.drag_finished(canceled);
		self.handle_dnd_actions(actions);
	}

	/// Answers an [`Event::TransferRequest`]: whether the user allowed the
	/// file transfer `id`.
	pub fn permit_transfer(&mut self, id: &str, allowed: bool) {
		let actions = self.host.transfers.permit(id, allowed);
		self.handle_transfer_actions(actions);
	}

	/// Produces the next batch of pending file-transfer replies. Call it
	/// until [`Screen::replies_pending`] stops growing (or simply whenever the
	/// pty write queue drains): a large file or signature is streamed out in
	/// bounded batches.
	pub fn poll_transfers(&mut self) {
		let actions = self.host.transfers.poll();
		self.handle_transfer_actions(actions);
	}

	/// Sets the directory relative paths of a file transfer are resolved
	/// against (the module defaults to `$HOME`).
	pub fn set_transfer_home_dir(&mut self, home: PathBuf) {
		self.host.transfers.set_home_dir(home);
	}

	/// Sets the password that lets a remote skip the file-transfer permission
	/// prompt (`file_transfer_confirmation_bypass`); `None` asks the user.
	pub fn set_transfer_bypass_password(&mut self, password: Option<String>) {
		self.host.transfers.set_bypass_password(password);
	}

	/// Whether replies are waiting for the embedder to write to the program,
	/// clipboard read answers ([`Screen::take_read_answers`]) included.
	#[must_use]
	pub const fn replies_pending(&self) -> bool {
		!self.replies.is_empty() || !self.answers.is_empty()
	}

	/// Resets the extended-protocol state of a terminal reset: called by the
	/// RIS / DECSTR code (`hard` = RIS).
	///
	/// The working directory and the shell integration's prompt options are
	/// dropped by both kinds of reset, while
	/// the hyperlink pool, the clipboard requests, the desktop notifications
	/// and the program status records (OSC 7501) only go away with a hard
	/// one (their text is gone then too). The pointer stacks and the active
	/// hyperlink are reset by the reset code itself. A command the shell
	/// started (`OSC 133;C`) runs on:
	/// the program that reset the terminal (`reset`, `kitten __benchmark__`)
	/// is that command, and only the shell's `D` or next prompt ends it.
	pub(super) fn reset_extended_state(&mut self, hard: bool) {
		self.shell.cwd = None;
		self.shell.cwd_host = None;
		self.shell.prompt_settings = super::osc::PromptSettings::default();
		self.shell.prompt_input = None;
		self.shell.prompt_redraw = false;
		self.shell.last_exit_status = 0;
		if hard {
			self.vt.links = super::links::HyperlinkPool::new();
			self.host.clipboard.reset();
			self.host.notifications.reset();
			self
				.host
				.notifications
				.set_support(self.host.notify_support);
			self.change_status(crate::status::Records::reset);
		}
	}
}
