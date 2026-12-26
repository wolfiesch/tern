//! Pictures, links and text another app shared with Tern: Tern in the share
//! sheet of Photos, a browser or Files (iOS's share extension, Android's
//! `ACTION_SEND`).
//!
//! The system hands over the text and copies of the files
//! ([`SystemEvent::Received`](stencil_window::system::SystemEvent::Received)) and
//! Tern asks which chat they go to ([`received`]): a new one, then every pane
//! whose program takes attachments ([`super::surface::attaches`]), by session,
//! the chat on screen first and ticked. The phone shell asks in a
//! [`phone_sheet`] of switcher rows; a wider window (an iPad) in a dialog over
//! the same list, ↑ ↓ and ↵ choosing. Choosing shows that chat and puts the
//! share in its prompt: files as + › Photo Library would
//! ([`super::attach::shared`]), text as a paste. Nothing is sent: what another
//! app shared is the user's to read first.
//!
//! A new chat is an agent block in a tab of its own, running the agent command
//! where a new block would start. Its share is held until its prompt takes a
//! draft ([`agents::takes_draft`]).
//!
//! Tern launched for the share lists nothing until its hosts connect: the
//! list fills in as their sessions arrive, saying meanwhile
//! which host it waits for. Cancel drops the share; the copies of its files
//! stay where the system put them, which a share a day later clears. Another
//! share while the chooser shows joins the one waiting.
//!
//! On iOS the share extension brings Tern forward by opening
//! [`SHARE_URL`], which asks for nothing more ([`open_url`]): what it shares
//! arrives as its own event.

use stencil_i18n::tr;
use stencil_kit::{
	DialogHandle, Listbox, ListboxAction, ListboxHandle, ListboxQuery, ListboxReveal, ListboxRow,
};
use stencil_platform::ShareData;
use stencil_ui::{Document, EventKind, NodeId, ui};

use super::{
	Tern,
	deck::{self, Card, Deck},
	phone,
	phone_sheet::{self, Detent, Dismiss, Spec},
	phone_switch,
	reactive::{self, Change, Phase, Reaction},
};
use crate::{
	plugins::ops::agents,
	program::Program,
	session::{Session, display_path, hosts::host_of},
	settings::AgentPlacement,
};

const RECEIVED: stencil_ui::Sheet = stencil_ui::sheet!("../../styles/received.css");

pub(in crate::view) fn install(app: &mut Tern) {
	reactive::install::<Received>(&mut app.ui, app.stage.root(), ());
}

impl Reaction for Received {
	type Props = ();

	const PHASE: Phase = Phase::Effects;
	const SCREENS: bool = true;

	fn react(app: &mut Tern, _: NodeId, _: &(), _: Change) {
		if app.received.held.iter().any(|held| held.due(&app.session)) {
			super::defer(&mut app.ui, hand_over);
		}
		let Some(chooser) = &app.received.chooser else {
			return;
		};
		let new = NewChat::of(app);
		let chats = chats(&app.session);
		let waiting = (new.is_none() && chats.is_empty()).then(|| match app.session.arriving() {
			Some(host) => tr!("stage.received.connecting_to", host = &host.name),
			None => tr!("stage.received.no_chats").into_owned(),
		});
		let headed = chats.iter().any(|c| c.space != chats[0].space);
		match chooser {
			Chooser::Sheet(page) => {
				sheet(&mut app.ui, *page, new.as_ref(), &chats, headed, waiting.as_deref());
			},
			Chooser::Dialog(dialog, list) => {
				dialog_rows(&mut app.ui, dialog.body, *list, new, chats, headed, waiting.as_deref());
			},
		}
	}
}

/// What Tern's iOS share extension opens to bring Tern forward once it
/// saved a share for it.
pub const SHARE_URL: &str = "tern://share";

/// A share waiting for a chat, and the chooser asking for one (a field of
/// the app).
#[derive(Default)]
pub struct Received {
	/// What was shared, in the order it was.
	share:   ShareData,
	/// The chooser on screen.
	chooser: Option<Chooser>,
	/// Choosers opened so far: a chooser's close drops the share only
	/// while it is the latest (another share reopens it).
	opened:  u64,
	/// Shares whose new chat is still starting.
	held:    Vec<Held>,
}

/// A share for the new chat in `pane`, until its prompt takes it.
struct Held {
	pane:  u64,
	share: ShareData,
}

impl Held {
	/// Whether its wait is over: its chat takes it, or never will.
	fn due(&self, s: &Session) -> bool {
		s.pane(self.pane)
			.is_none_or(|p| agents::exited(p) || agents::takes_draft(p))
	}
}

/// Where a share goes.
#[derive(Clone, Copy)]
enum To {
	/// A new chat.
	New,
	/// The chat in this pane.
	Chat(u64),
}

/// The chooser's row for a new chat.
struct NewChat {
	/// The agent's icon.
	card:  Card,
	/// The agent command and where it would start.
	place: String,
}

impl NewChat {
	/// `None` where no agent can start: without an agent command, or on a
	/// phone no host is connected to.
	fn of(app: &Tern) -> Option<Self> {
		let command = app.session.settings.agent_command.trim();
		if command.is_empty() || phone::greets(app) {
			return None;
		}
		Some(Self {
			card:  Card {
				pane:    0,
				program: Program::of_line(command),
				icon:    None,
				glyph:   None,
				mark:    None,
				still:   true,
			},
			place: format!("{command} · {}", display_path(&app.session.start_dir())),
		})
	}
}

/// The chooser's native surface. The listbox owns its selection and rows.
enum Chooser {
	/// The phone sheet's page.
	Sheet(NodeId),
	/// The dialog and its keyboard-navigable list.
	Dialog(DialogHandle, ListboxHandle),
}

/// A chat the share can go to.
struct Chat {
	/// The session's stable identity, independent of its heading.
	space:   u64,
	/// Its pane.
	pane:    u64,
	/// Its program's icon.
	card:    Card,
	/// What it is called.
	title:   String,
	/// Where it works.
	place:   String,
	/// Its session's name (and host's, while several hosts have sessions).
	session: String,
	/// It is on screen.
	on:      bool,
}

/// Another app shared `share` with Tern: asks which chat it goes to.
pub fn received(app: &mut Tern, share: &ShareData) {
	if share.is_empty() {
		return;
	}
	tracing::info!(files = share.files.len(), text = share.text.is_some(), "shared with Tern");
	let waiting = &mut app.received.share;
	waiting.files.extend_from_slice(&share.files);
	if let Some(text) = &share.text {
		match &mut waiting.text {
			Some(before) => {
				before.push('\n');
				before.push_str(text);
			},
			none => *none = Some(text.clone()),
		}
	}
	// A phone client takes the shell its width calls for first, which no
	// render may have applied yet (Tern launched for the share).
	if phone::client(app) {
		phone::apply(app);
	}
	app.received.opened += 1;
	let opened = app.received.opened;
	dismiss(app);
	let title = tr!("stage.received.attach_to_a_chat").into_owned();
	let sub = subject(&app.received.share);
	if phone::on(app) {
		let spec = Spec::new(title)
			.sub(sub)
			.dismiss(Dismiss::Cancel)
			.at(Detent::Medium)
			.class("rc-sheet")
			.on_close(move |app| dropped(app, opened));
		phone_sheet::open(app, spec, |app, parts| {
			app.ui
				.on_action(parts.page, move |doc, &Choose(to): &Choose| {
					super::defer(doc, move |app| choose(app, opened, to));
					true
				});
			app.received.chooser = Some(Chooser::Sheet(parts.page));
		});
	} else {
		let body = app.ui.body();
		let dialog = stencil_kit::Dialog::new(title)
			.subtitle(sub)
			.dismiss_on_backdrop()
			.on_close(move |doc| crate::view::defer(doc, move |app| dropped(app, opened)))
			.open(&mut app.ui, body);
		app.ui.add_class(dialog.card, "rc-dialog");
		app.ui
			.attach_component_sheets(dialog.body, "tn-received", &[RECEIVED]);
		let list = Listbox::new(Vec::new())
			.class("rc-list")
			.initial_selection(true)
			.virtual_rows(false)
			.mount(&mut app.ui, dialog.body);
		app.ui
			.attach_component_sheets(list.root, "tn-received-list", &[
				stencil_kit::LISTBOX_SHEET,
				RECEIVED,
			]);
		app.ui.on(dialog.card, EventKind::KeyDown, move |doc, ev| {
			if doc.attr(list.root, "hidden").is_none() && list.key(doc, ev, ListboxQuery::Empty) {
				ev.prevent();
			}
		});
		app.ui
			.on_action(list.root, move |doc, action: &ListboxAction| {
				if let ListboxAction::Activate(i, _) = *action
					&& let Some(&to) = doc
						.state::<Destinations>(list.root)
						.and_then(|d| d.0.get(i))
				{
					super::defer(doc, move |app| choose(app, opened, to));
				}
				true
			});
		app.received.chooser = Some(Chooser::Dialog(dialog, list));
	}
	app.render();
}

/// Whether `url` is [`SHARE_URL`]: the share it stands for arrives as
/// [`received`]'s event, so it asks for nothing.
pub fn open_url(url: &str) -> bool {
	url == SHARE_URL
}

/// What `share` is called: its file's name, or how many there are; without
/// files, its text's first line.
fn subject(share: &ShareData) -> String {
	match share.files.as_slice() {
		[] => {
			let text = share.text.as_deref().unwrap_or_default();
			text.lines().next().unwrap_or_default().to_owned()
		},
		[one] => super::upload::name_of(one),
		files => tr!("stage.received.pictures", count = files.len()),
	}
}

/// Every chat that takes attachments, by session (the one on screen first,
/// then the switcher's order), each session's in its tabs' order with the
/// chat on screen leading.
fn chats(s: &Session) -> Vec<Chat> {
	let focus = s.focus_id();
	let front = focus.and_then(|id| s.pane_tab(id)).map(|t| t.space);
	let mut spaces: Vec<_> = s.spaces.iter().collect();
	spaces.sort_by_key(|space| Some(space.id) != front);
	let hosts = spaces
		.first()
		.is_some_and(|first| spaces.iter().any(|sp| host_of(sp.id) != host_of(first.id)));
	let mut chats = Vec::new();
	for space in spaces {
		let session = match s.host(host_of(space.id)).filter(|_| hosts) {
			Some(host) => {
				tr!("stage.received.session_on_host", session = &space.name, host = &host.name)
			},
			None => space.name.clone(),
		};
		for tab in s.tabs.iter().filter(|t| t.space == space.id) {
			for id in tab.root.leaves() {
				let Some(p) = s.pane(id).filter(|p| super::surface::attaches(p)) else {
					continue;
				};
				chats.push(Chat {
					space:   space.id,
					pane:    id,
					card:    Card { mark: None, ..Card::of(s, p) },
					title:   p.label(),
					place:   s.place(p).label,
					session: session.clone(),
					on:      focus == Some(id),
				});
			}
		}
	}
	// Its session is first: leading the list, the chat on screen leads it.
	if let Some(at) = chats.iter().position(|c| c.on) {
		let on = chats.remove(at);
		chats.insert(0, on);
	}
	chats
}

struct Choose(To);

fn sheet(
	ui: &mut Document,
	page: NodeId,
	new: Option<&NewChat>,
	chats: &[Chat],
	headed: bool,
	waiting: Option<&str>,
) {
	let groups = chats.chunk_by(|a, b| a.space == b.space);
	ui!(retain ui, page =>
		<div>
			if let Some(text) = waiting { <p class="pw-none">{text}</p> }
			if let Some(new) = new { {|doc, parent| new_group(doc, parent, new)} }
			for group in groups, key = group[0].space {
				<div>
					if headed { <h3 class="ps-section">{&group[0].session}</h3> }
					{|doc, parent| chat_group(doc, parent, group)}
				</div>
			}
		</div>
	);
}

fn new_group(ui: &mut Document, parent: NodeId, new: &NewChat) -> NodeId {
	let title = tr!("stage.received.new_chat");
	let group = ui!(retain ui, parent =>
		<div class="ps-group" role="group" aria-label={title.as_ref()}/>
	);
	let deck = Deck { cards: vec![new.card], ..Deck::default() };
	ui.reconcile_children(
		group,
		std::iter::once((group, 0_u64, ())),
		|doc, parent, _, ()| {
			let row = phone_switch::item(doc, parent, &deck, &title, &new.place, false, false);
			doc.on(row, EventKind::Click, |doc, ev| {
				doc.emit(ev.current, Choose(To::New));
			});
			row
		},
		|doc, row, _, ()| {
			phone_switch::patch_item(doc, row, &deck, &title, &new.place, false, false);
		},
	);
	group
}

fn chat_group(ui: &mut Document, parent: NodeId, chats: &[Chat]) -> NodeId {
	let group = ui!(retain ui, parent =>
		<div class="ps-group" role="group" aria-label={chats[0].session.as_str()}/>
	);
	ui.reconcile_children(
		group,
		chats.iter().map(|c| (group, c.pane, c)),
		|doc, parent, &pane, chat| {
			let deck = Deck { cards: vec![chat.card], ..Deck::default() };
			let row = phone_switch::item(doc, parent, &deck, &chat.title, &chat.place, chat.on, false);
			doc.on(row, EventKind::Click, move |doc, ev| {
				doc.emit(ev.current, Choose(To::Chat(pane)));
			});
			row
		},
		|doc, row, _, chat| {
			let deck = Deck { cards: vec![chat.card], ..Deck::default() };
			phone_switch::patch_item(doc, row, &deck, &chat.title, &chat.place, chat.on, false);
		},
	);
	group
}

/// The listbox activates a source index, not a row's position on screen.
struct Destinations(Vec<To>);

fn dialog_rows(
	ui: &mut Document,
	body: NodeId,
	list: ListboxHandle,
	new: Option<NewChat>,
	chats: Vec<Chat>,
	headed: bool,
	waiting: Option<&str>,
) {
	ui!(retain ui, body => <p class="rc-none" hidden={waiting.is_none()}>{waiting}</p>);
	ui.set_attr(list.root, "hidden", waiting.is_some());
	let mut destinations = ui
		.state_mut::<Destinations>(list.root)
		.map(|d| std::mem::take(&mut d.0))
		.unwrap_or_default();
	let listed = destinations.iter().any(|to| matches!(to, To::Chat(_)));
	destinations.clear();
	// ↵ goes to the chat on screen, not to the new one above it.
	let on = chats
		.iter()
		.position(|c| c.on)
		.filter(|_| !listed)
		.map(|at| at + usize::from(new.is_some()));
	let mut cards = Vec::with_capacity(chats.len() + 1);
	let mut rows = Vec::with_capacity(chats.len() + 1);
	if let Some(new) = new {
		destinations.push(To::New);
		cards.push(new.card);
		rows.push(ListboxRow {
			label: tr!("stage.received.new_chat").into_owned(),
			detail: new.place,
			key: Some(0),
			..ListboxRow::default()
		});
	}
	for chat in chats {
		destinations.push(To::Chat(chat.pane));
		cards.push(chat.card);
		rows.push(ListboxRow {
			group: if headed { chat.session } else { String::new() },
			label: chat.title,
			detail: chat.place,
			selected: chat.on,
			key: Some(chat.pane),
			..ListboxRow::default()
		});
	}
	list.set_rows(ui, rows, "");
	if let Some(on) = on {
		list.select_source(ui, on, ListboxReveal::Nearest);
	}
	for (index, row) in list.shown_nodes(ui) {
		if let Some(lead) = ui.children(row).first().copied() {
			ui.remove_attr(lead, "hidden");
			let deck = Deck { cards: vec![cards[index]], ..Deck::default() };
			ui!(patch ui, lead => <span class="ck-ic">{deck::IconStack(&deck)}</span>);
		}
	}
	ui.set_state(list.root, Destinations(destinations));
}

/// Shows the chat `to` names, started when it is a new one, and puts the
/// share in its prompt.
fn choose(app: &mut Tern, opened: u64, to: To) {
	if opened != app.received.opened || app.received.chooser.is_none() {
		return;
	}
	let possible = match to {
		To::New => NewChat::of(app).is_some(),
		To::Chat(pane) => app.session.pane(pane).is_some_and(super::surface::attaches),
	};
	if !possible {
		return;
	}
	let share = std::mem::take(&mut app.received.share);
	dismiss(app);
	match to {
		To::New => {
			let command = app.session.settings.agent_command.clone();
			let cwd = app.session.start_dir();
			let pane = app
				.session
				.new_agent(cwd, command, Some(AgentPlacement::NewTab));
			tracing::debug!(pane, "a share starts a chat");
			app.received.held.push(Held { pane, share });
			app.render();
		},
		To::Chat(pane) => {
			tracing::debug!(pane, "a share goes to a chat");
			app.session.focus(pane);
			app.render();
			deliver(app, pane, &share);
		},
	}
}

/// Delivers the held shares whose chat takes them now. One whose chat was
/// closed goes with it; one whose chat ended is told of.
fn hand_over(app: &mut Tern) {
	let due: Vec<Held> = app
		.received
		.held
		.extract_if(.., |held| held.due(&app.session))
		.collect();
	for Held { pane, share } in due {
		match app.session.pane(pane).map(agents::exited) {
			None => {},
			Some(true) => super::attach::failed(
				app,
				&subject(&share),
				&tr!("cli.plugins_ops_agents.agent_has_exited"),
			),
			Some(false) => deliver(app, pane, &share),
		}
	}
}

/// Puts `share` in pane `pane`'s prompt, unsent: its files, then its text.
fn deliver(app: &mut Tern, pane: u64, share: &ShareData) {
	if !share.files.is_empty() {
		if app.session.pane(pane).is_some_and(super::surface::attaches) {
			super::attach::shared(app, pane, &share.files);
		} else {
			super::window::paste_files(app, pane, share.files.clone());
		}
	}
	if let Some(text) = &share.text {
		super::ask::paste(app, pane, text, Vec::new());
	}
}

/// Closes the chooser on screen, if any.
fn dismiss(app: &mut Tern) {
	match app.received.chooser.take() {
		Some(Chooser::Sheet(_)) => phone_sheet::close(app),
		Some(Chooser::Dialog(dialog, _)) => dialog.close(&mut app.ui),
		None => {},
	}
}

/// Chooser `opened` was dismissed (Cancel, Esc, the scrim): the share goes
/// with it, unless a later one reopened it.
fn dropped(app: &mut Tern, opened: u64) {
	if app.received.opened == opened {
		app.received.share = ShareData::default();
		app.received.chooser = None;
	}
}
