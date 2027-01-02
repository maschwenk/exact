//! Documents with the same script hold it once until they are written.
use super::*;
use crate::census::Census;
use crate::regressions_tests::fixture;
use std::path::Path;

/// Routes under one large shell. With `reads`, a resource keeps the script of each page awake.
/// A press can change the route if `moves`. If not, each page's script starts with its own address.
fn app(routes: usize, panels: usize, reads: bool, menu: bool, moves: bool) -> String {
    use std::fmt::Write;
    let mut source = String::new();
    if reads {
        source.push_str("source items() -> string[]:\n  url \"https://api.example/items\"\n");
    }
    source.push_str("routes nav:\n  p0 \"/\" render=build\n");
    for i in 1..routes {
        writeln!(source, "  p{i} \"/p{i}\" render=build").unwrap();
    }
    source.push_str("component App:\n");
    if reads {
        source.push_str("  resource latest = items() as shape string[] else empty()\n");
    }
    for i in 0..panels {
        write!(
            source,
            "  state n{i} = 0\n  action add{i}:\n    n{i} = n{i} + 1\n"
        )
        .unwrap();
    }
    if moves {
        source.push_str("  action move:\n    nav = push(nav, \"/p1\")\n");
    }
    source.push_str("  view:\n    main:\n");
    if moves {
        source.push_str("      button \"Move\" press=move\n");
    }
    if menu {
        source.push_str("      button \"Open\" popovertarget=\"menu\"\n      column id=\"menu\" role=\"menu\" popover=\"auto\":\n        button \"One\" role=\"menuitem\" press=add0\n");
    }
    if reads {
        source.push_str("      for item in latest key=item:\n        text item\n");
    }
    for i in 0..panels {
        write!(
            source,
            "      column padding=(n{i} > 1 ? 12 : 4) background-color=\"rgb(10, 20, 30)\" border-radius=6:\n        button `Panel {i} ${{n{i}}}` press=add{i}\n        if n{i} > 2:\n          text `Panel {i} has ${{n{i}}}` background-color=\"rgb(10, 20, 30)\" border-radius=6\n"
        )
        .unwrap();
    }
    source.push_str("      h1 `Page ${top(nav).name}`\n");
    source
}

/// The same app with a route table that a request server answers in part.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Answered {
    /// Every route is built.
    None,
    /// Only the not-found page is rendered for each request.
    Missing,
    /// Every route but the first is, and the not-found page is built.
    Routes,
}

impl Answered {
    const ALL: [Self; 3] = [Self::None, Self::Missing, Self::Routes];

    fn app(self, source: &str) -> String {
        let missing = match self {
            Self::None => return source.to_owned(),
            Self::Missing => "request",
            Self::Routes => "build",
        };
        // Only an app with a stack can have such routes beside a built one.
        let source = source
            .replace("    main:\n", "    main navigationKey=`${top(nav).id}`:\n")
            .replace(
                "      h1 `Page ${top(nav).name}`\n",
                "      for tab in nav.tabs key=tab.name:\n        for visit in tab.stack key=visit.id:\n          column navigationKey=`${visit.id}`:\n            h1 `Page ${visit.name}`\n",
            );
        let (home, rest) = source.split_once(" render=build\n").unwrap();
        let (routes, app) = rest.split_once("component App:\n").unwrap();
        let routes = match self {
            Self::Routes => routes.replace(" render=build\n", " render=request\n"),
            _ => routes.to_owned(),
        };
        format!("{home} render=build\n{routes}  notfound render={missing}\ncomponent App:\n{app}")
    }

    fn census(self) -> Census {
        let mut census = Census::default();
        census.prepare_requests = (self != Self::None).then(Default::default);
        census
    }
}

fn read(folder: &Path, under: &str, files: &mut Files) {
    for entry in std::fs::read_dir(folder).unwrap() {
        let path = entry.unwrap().path();
        let name = format!("{under}{}", path.file_name().unwrap().to_str().unwrap());
        if path.is_dir() {
            read(&path, &format!("{name}/"), files);
        } else {
            files.insert(name, std::fs::read(path).unwrap());
        }
    }
}

/// What a build writes, with the scripts of its pages apart or in them, and the private files of a
/// request server.
fn published(source: &str, answered: Answered, whole_scripts: bool) -> Files {
    let (temp, mut request) = fixture(&answered.app(source));
    request.development = false;
    let mut census = answered.census();
    // A request server needs a route that waits for an answer.
    let serves = answered == Answered::Routes && source.contains("source items()");
    if !serves {
        census.prepare_requests = None;
    }
    let work = std::rc::Rc::get_mut(&mut census.publication_work).unwrap();
    work.whole_scripts = whole_scripts;
    let built = crate::build_for(
        &request,
        None,
        crate::ColdEntries::Automatic,
        crate::drawing::Transport::Worker,
        crate::Measure::RawOnly,
        &mut census,
    );
    assert_eq!(built.exit_code, 0, "{:?}", built.findings);
    let mut files = Files::new();
    read(&request.out, "", &mut files);
    for entry in std::fs::read_dir(temp.path()).unwrap() {
        let path = entry.unwrap().path();
        if path.is_file() {
            // The name is random.
            let kind = path.extension().unwrap().to_str().unwrap();
            files.insert(format!("private {kind}"), std::fs::read(&path).unwrap());
        }
    }
    let private = files.keys().filter(|name| name.starts_with("private "));
    assert_eq!(private.count(), if serves { 2 } else { 0 });
    files
}

#[test]
fn pages_are_written_the_same_with_their_script_apart() {
    for (name, source, door, external) in [
        ("awake", app(3, 6, true, false, true), false, false),
        ("menu", app(3, 6, true, true, true), false, false),
        ("door", app(3, 80, false, true, true), true, false),
        ("still", app(3, 6, true, false, false), false, false),
        ("still door", app(3, 80, false, false, false), true, false),
        ("file", app(5, 160, false, true, true), false, true),
    ] {
        let moves = source.contains("action move:");
        let files = published(&source, Answered::None, false);
        let pages = files.iter().filter(|(name, _)| name.ends_with(".html"));
        let pages: Vec<_> = pages
            .map(|(_, page)| std::str::from_utf8(page).unwrap())
            .filter(|page| page.contains("Page "))
            .collect();
        let has = |text: &str| pages.iter().all(|page| page.contains(text));
        assert_eq!(has("function _boot("), door, "{name}");
        assert_eq!(has("<script defer src=\"/regions/"), external, "{name}");
        assert!(files == published(&source, Answered::None, true), "{name}");
        // The apps that a press moves are enough for the other tables, without the slowest one.
        let others = if moves && !external { 1.. } else { 3.. };
        for &answered in &Answered::ALL[others] {
            let [apart, whole] = [false, true].map(|whole| published(&source, answered, whole));
            assert!(apart == whole, "{name}, {answered:?}");
        }
    }
}

#[test]
fn a_check_reports_the_same_with_scripts_apart() {
    // The empty value of a binary tree of depth 12 is too large for the request renderer.
    let mut large = "type T0 = { a: string, b: string }\n".to_owned();
    for i in 0..11 {
        large += &format!("type T{} = {{ a: T{i}, b: T{i} }}\n", i + 1);
    }
    large += &app(3, 6, true, false, true)
        .replace("-> string[]", "-> T11")
        .replace(
            "as shape string[] else empty()",
            "as shape T11 else empty()",
        )
        .replace(
            "      for item in latest key=item:\n        text item\n",
            "      text \"Loaded\"\n",
        );
    for (source, refused) in [(app(3, 6, true, false, true), false), (large, true)] {
        for answered in Answered::ALL {
            let [apart, whole] = [false, true].map(|whole_scripts| {
                let (_temp, mut request) = fixture(&answered.app(&source));
                request.development = false;
                let mut census = answered.census();
                census.check_only = true;
                let work = std::rc::Rc::get_mut(&mut census.publication_work).unwrap();
                work.whole_scripts = whole_scripts;
                match crate::prepare_checked(&request, &mut census, None) {
                    Ok(prepared) => (false, format!("{:?}", prepared.warnings)),
                    Err(errors) => (true, format!("{errors:?}")),
                }
            });
            assert_eq!(apart, whole, "{answered:?}");
            let refused = refused && answered == Answered::Routes;
            assert_eq!(apart.0, refused, "{answered:?}: {}", apart.1);
        }
    }
}

#[test]
fn documents_hold_a_shared_script_once() {
    let sources = [
        (6, true, true),
        (80, false, true),
        (6, true, false),
        (80, false, false),
    ];
    for (panels, reads, moves) in sources {
        // The pages of a stack do not start with their address, so one app of each size is enough.
        for &answered in &Answered::ALL[..if moves { 3 } else { 1 }] {
            for check_only in [true, false] {
                let source = answered.app(&app(3, panels, reads, false, moves));
                let (_temp, mut request) = fixture(&source);
                request.development = false;
                let mut census = answered.census();
                census.check_only = check_only;
                let site =
                    crate::build_prepare::prepare_mapped(&request, &mut census, None, &mut None)
                        .unwrap();
                let case = format!("{panels} {moves} {answered:?} {check_only}");
                let places: Vec<_> = site.inline.values().collect();
                let copies: BTreeSet<_> =
                    places.iter().map(|place| place.script.as_ptr()).collect();
                let pages = if answered == Answered::None { 3 } else { 4 };
                assert_eq!(places.len(), pages, "{case}");
                // Of a stack, the first page and a built not-found page can have another script.
                let texts: BTreeSet<_> = places.iter().map(|place| place.script.as_str()).collect();
                assert_eq!(texts.len(), copies.len(), "{case}");
                let most = if answered == Answered::None { 1 } else { 3 };
                assert!(texts.len() <= most, "{case}");
                let script: usize = texts.iter().map(|text| text.len()).sum();
                let sum = |bytes: &Files| bytes.values().map(Vec::len).sum::<usize>();
                let own = places.iter().flat_map(|place| &place.own);
                let own: usize = own.map(|(_, text)| text.len()).sum();
                if answered == Answered::None {
                    assert_eq!(own == 0, moves, "{case}");
                }
                let held = held(&site.files, &site.inline, &Modules::new());
                assert_eq!(held, sum(&site.files) + own + script, "{case}");
            }
        }
    }
}

#[test]
fn a_page_keeps_its_own_lines_apart_from_the_shared_script() {
    let pool = Pool::default();
    let page = |name: &str| {
        let own = [format!("const at={name};"), format!("go({name});")];
        let script = format!("<script>{}let a;{}b()</script>", own[0], own[1]);
        let place = Place::new(6, Arc::new(script.clone()), &own, &pool);
        (script, place)
    };
    let (script, place) = page("1");
    let (_, other) = page("22");
    assert!(Arc::ptr_eq(&place.script, &other.script));
    let whole = format!("<body>{script}</body>");
    for at in 0..=whole.len() {
        let mut files = Files::from([("a".into(), b"<body></body>".to_vec())]);
        let mut inline = Inline::from([("a".into(), page("1").1)]);
        insert(&mut files, &mut inline, "a", at, "+");
        let site = Site::new(&files, &inline);
        let mut expected = whole.clone();
        expected.insert(at, '+');
        assert_eq!(site.text("a").unwrap(), expected, "at {at}");
        assert!(Arc::ptr_eq(&inline["a"].script, &place.script), "at {at}");
    }
}
