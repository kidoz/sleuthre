# GUI windows, menus, and shortcuts

The desktop application is built with egui/eframe. It opens one project at a time and lays out
navigation, views, and dialogs around that project.

## Windows

Use **Windows → group → name** or type `@` and the view name in the command bar. Views that do not apply to the current project show an empty
state with instructions.

| Window | Purpose |
|---|---|
| **Disassembly** | Instructions, resolved targets, clickable reference counts and editable comments |
| **Graph** | Control-flow graph with selectable instructions and highlighted back edges |
| **Pseudocode** | Decompiled C-like output for the selected function |
| **Hex View** | Browse, find, inspect and edit mapped bytes |
| **Triage** | Load-time report: digest, format, architecture, entry point, entropy, segments, imports, findings |
| **Strings** | Sortable string results, text and encoding filters, previews and incoming references |
| **Imports** | Imported symbols, libraries and incoming references |
| **Exports** | Exported symbols, mapped sections and incoming references |
| **Edit History** | [Search this session’s edits, compare values and undo or redo a range](#edit-history) |
| **Structures** | [Browse type layouts, preview fields and edit definitions](#structures-and-data-types) |
| **Call Graph** | Callers and callees around the current function |
| **Cross References** | Incoming and outgoing references for a function or exact address, with source instructions |
| **Entropy** | Per-region entropy visualization and interpretation |
| **Signatures** | Signature manager: list, add, and apply function signatures |
| **Binary Diff** | Compare the open binary against a second file |
| **Archives** | Browse, preview, and extract archive entries |
| **Data Inspector** | [Explore nested fields and edit memory overlays](#data-inspector) |
| **Source Compare** | Compare binary functions against a source directory |
| **Tabular** | View CSV and TSV files |
| **Images** | Preview an image file or a folder of images |
| **Bytecode** | Disassemble a bytecode blob with an opcode table |
| **Debugger** | GDB Remote connection, stepping, registers, memory, breakpoints |
| **Inference Evidence** | Struct-inference candidates with evidence; accept, reject, or reset |

## Navigating the workspace

![The selected call to OutputDebugStringA and its target in Inspector](../screenshots/navigation.png)

Use the dropdown beside the navigation band to switch between Segments, Functions,
Analysis and Entropy.

**View → Inspector** shows the selected address, function, references, comment and bookmark.
It starts hidden and automatically yields space on narrow windows. **View → Compact rows**
reduces the function row height. Sleuthre remembers both choices and your theme.

### Workspace layouts

With a project open, choose **Layout** beside **Help**. Hover over a
built-in or saved layout to preview it. The blue border marks the pane
that will have focus. Smaller labels show the other tabs in each pane.
The summary counts panes, tabs, floating windows and pins. It also shows
whether the layout includes Inspector or Output.

![Preview of Debugging beside the Layout menu while Analysis remains active](../screenshots/layout-preview.png)

For a [keyboard preview](../screenshots/palette-preview.png), type `>layout` in
the command bar and optionally add a name. Use **↑** and **↓** to browse
arrangements. Press **Enter** to switch or **Escape** to keep your current
layout and its undo history. This also works when there is too little space
beside the menu. Switching keeps the selected address and project edit history.

| Layout | Shortcut | Starting arrangement |
|---|---|---|
| **Analysis** | `Ctrl+1` / `Cmd+1` | Disassembly and Pseudocode, with Graph and Cross References as alternate tabs |
| **Debugging** | `Ctrl+2` / `Cmd+2` | Disassembly and Hex View tabs above Debugger. Switching does not start a connection. |
| **Data inspection** | `Ctrl+3` / `Cmd+3` | Hex View and Data Inspector, with Strings and Structures as alternate tabs |
| **Default** | Layout menu | A single Disassembly pane |

Analysis and Data inspection start with stacked panes on narrow windows.
Drag a tab to a pane edge to split the view, or drag a divider to resize it.
Each layout remembers its tab order, pinned and active tabs, split proportions, floating
windows, panel sizes and Inspector and Output visibility. Sleuthre restores
the last layout when you open a project after restarting.

- **Save layout as…** creates a separate copy and switches to it. You can keep
  up to eight named copies across projects on this computer.
- **Rename layout…** and **Delete layout…** apply to the active named copy.
  Confirming deletion switches to Default.
- **Reset layout…** restores the starting arrangement of the active built-in
  layout for the current window size. Save a copy first to keep your changes.

### Undo and redo layout changes

Choose **Layout → Undo Layout Change** or **Redo Layout Change**. The
menu shows which part of the layout will change. You can also type
`>undo layout` or `>redo layout` in the command palette.

![Layout menu showing the next undo for tabs and panes and redo for tab pins](../screenshots/layout-history.png)

For example, after closing several tabs together, undo once to restore the
group, including its pins and the previously selected tab. Layout history
also covers splits, swaps, divider changes, floating windows and panel
visibility. Switching between open tabs leaves the history in place.
Your current address and project edits stay unchanged. **Edit → Undo**
and **Edit → Redo** still apply to project edits.

Sleuthre keeps up to 32 changes in memory for the active layout. A new
layout change clears redo. Switching projects or layouts, saving a new
copy or restarting starts a fresh history. Exit Focus Mode to use these
commands.

### Split and move tabs

Right-click a tab, including a background tab, to change where it appears.
Use **Windows** or the command palette for the active tab. Leave Focus Mode
first so the panes are visible.

| Command | Result |
|---|---|
| **Split Right** | Move the tab into a new pane beside the original pane. |
| **Split Below** | Move the tab into a new pane underneath the original pane. |
| **Move to Another Pane** | Append the tab to an existing pane and select it there. |

Splitting requires at least two tabs in the same pane. For example, open
**Hex View** alongside **Disassembly** in the tab bar, then right-click
**Hex View** and choose **Split Right** to see both views at once. Drag
the divider to resize them.

The move menu names each destination by its visible tab and marks floating
windows. Hover over a destination to preview it. If the main workspace is
empty, choose **Main workspace** to dock a floating tab there.

![Moving Graph into the highlighted Pseudocode pane from the tab menu](../screenshots/arrange-tabs.png)

Type `>split` to choose a direction or `>move` followed by a destination
name. Use the arrow keys to preview the highlighted choice, **Enter** to
apply it, or **Escape** to cancel. Pins and the selected address stay intact.
Moving the last tab out of a pane removes that pane and keeps Recently Closed
unchanged.

### Swap and resize panes

Right-click any tab in a pane and choose **Swap Panes**. Hover over a
destination to highlight both panes, then select it to exchange their
entire tab groups. This works across docked and floating windows. Each
group keeps its tab order, pins and visible tab. The dividers stay in
place and focus follows the current view.

![Swap Panes highlights the Disassembly and Pseudocode panes while Hex View stays in place](../screenshots/swap-panes.png)

Choose **Equalize Pane Sizes** to give each pane in that window roughly
the same area. Hover to preview the new dividers. Expand any collapsed
panes in the window first. In tight spaces, minimum pane sizes can limit
how evenly the space is divided.

Both commands are also in **Windows** for the active pane. In the command
palette, type `>swap` followed by the destination's visible tab name
(for example, `>swap pseudocode`) or type `>equalize`. Use the arrow keys
to preview a choice, **Enter** to apply it or **Escape** to cancel.

### Pinned tabs

Right-click a tab and choose **Pin Tab** to protect it from accidental closure.
You can do this on a background tab without switching views. For the active
tab, choose **Windows → Pin Active Tab** or enter `>Pin Active Tab` in the
command bar. Right-click a pinned tab and choose **Unpin Tab** to allow closing it.

![Pinned Disassembly and Pseudocode tabs with Pin Tab highlighted in the Graph tab menu](../screenshots/pinned-tabs.png)

A pin replaces the tab’s close button. Middle-clicking the tab or closing
its whole pane or floating window leaves it open. You can still drag the tab
and close unpinned neighbors individually. Pins appear in the quick view
switcher and Focus Mode. Leave Focus Mode to change them.

Pins belong to the layout and survive restarts. **Save layout as…** copies
them into the new layout. **Reset layout…** clears them from the active preset.

### Close multiple tabs

Right-click a tab to manage its pane. Each command shows how many tabs it
will close. Hover to preview their names. Pinned tabs and other panes stay open,
including panes in floating windows.

| Command | Tabs closed in this pane |
|---|---|
| **Close Other Tabs** | All unpinned tabs except the one you right-clicked |
| **Close Tabs to the Right** | Unpinned tabs after the one you right-clicked |
| **Close Unpinned Tabs** | Every unpinned tab, including the one you right-clicked if it is unpinned |

![Preview of Edit History and Hex View before closing tabs to the right of Graph](../screenshots/close-tabs.png)

For the active tab, use **Windows → Close Tabs** or type `>close` in the
command bar. Leave Focus Mode to use these commands.

Press **Ctrl+Shift+T** (**Cmd+Shift+T** on macOS) repeatedly to
[reopen the closed tabs](#reopen-a-closed-view) from left to right.
If you close the last view, you can reopen it or choose **Browse Views…**
without leaving the project.

### Quick view switcher

With two or more views open, tap **Ctrl+Tab** to return to the last view you
used. Tap it again to switch back. Use the **Control** key on macOS too.

![The switcher with Pseudocode selected and Disassembly still active](../screenshots/view-switcher.png)

- Hold **Ctrl** and press **Tab** to cycle through open views, most recently
  used first. **Shift+Tab** cycles backward. You can also use **↑** and **↓**.
- Release **Ctrl** to activate the highlighted view. **Escape** cancels.
  Moving the highlight leaves the active tab and address unchanged.
- Choose **Windows → Switch View…** or enter `>Switch View` in the command
  bar to browse without holding a key. Press **Enter** or click a row to switch.
- Selecting a floating view brings its window forward. [Focus Mode](#focus-mode)
  also lists temporary views until you restore the layout.

The switcher keeps the dock order and address history intact. It starts a new
recent list when you change layouts or projects. Close any open menu or dialog
and leave the text field before using the shortcut.

### Reopen a closed view

Press **Ctrl+Shift+T** (**Cmd+Shift+T** on macOS) to reopen the last view
you closed. Press it again for the next one. You can also choose **Windows →
Reopen Closed View** or type `>Reopen Closed View` in the command bar. When
several views are closed, **Windows → Recently Closed** lets you choose one
by name and, where applicable, address.

Code views, Cross References, Data Inspector and Hex View return to the
address selected at close. Hex View also restores the byte selection. Use
**Back** to return to the address you were working at before reopening.
List views such as Strings leave the address unchanged.

Reopening exits Focus Mode. Sleuthre looks for the original neighboring tabs
and can restore floating windows and simple splits. If a docked pane is gone
and its split cannot be restored, the view opens in the focused pane.
Switching layouts, resetting the layout or changing projects clears the list.

### Focus Mode

Press **F11** to maximize the active view. You can also double-click a tab,
right-click it and choose **Focus this view**, or use **View → Focus Mode**.

![Disassembly in Focus Mode with the view picker, command bar and Restore layout button](../screenshots/focus-mode.png)

- Choose another open tab from the view picker. **More views…** opens the
  command bar with `@` ready for a view name. You can also follow links, use
  **Space** to switch between Disassembly and Graph, or use **G** to jump.
- Press **F11** again or click **Restore layout** to return to the original
  panes and active tab. The selected address, navigation history and project
  edits carry over. Views opened only in Focus Mode stay out of the saved layout.
- Comparing code views or choosing a workspace layout exits Focus Mode.
  Saving a project while focused preserves the regular arrangement for next time.

If a text field has focus, click outside it before pressing **F11**. **Escape**
keeps its usual behavior in the current search, menu or editor.

### Finding and bookmarking functions

Type a name or hexadecimal address in **Functions**. Name matches are case-insensitive.
Exact matches come first, then prefixes, substrings and letters in order. Use `0x` before
hex digits to search only addresses. Press **Enter** to jump to the first result or
**Escape** to clear the search. Click a row to jump directly to that function.

- Combine a category with a tag and **Bookmarked**. **User** excludes imports.
  **Imports** and **Exports** match function entry addresses. **Unnamed** includes
  empty names and names starting with `sub_` or `fcn_`. **Tagged** matches any tag.
- Click a column heading to sort, then click again to reverse the order. **Xrefs**
  counts incoming references. Choose **Best match** during a search to restore relevance
  ranking. **Clear filters** shows all functions and keeps your column sort.
- Click the ribbon beside a function to add or remove a bookmark without moving the
  cursor. Right-click the row to edit a bookmark note or manage tags. Undo restores
  a removed bookmark and its note.
- **Bookmarked** matches function entries only. The **Bookmarks** list below also
  includes individual instructions. Click a bookmark to jump or right-click to edit it.

Jumping to a function scrolls it into view if it matches the filters. Sleuthre saves
search text, filters and sorting locally for up to 16 projects. Drag the column dividers
to resize the address, size and reference columns. Widths apply across projects.

### Bookmarks and history

Click **Browse…** beside Bookmarks or **History** beside the toolbar navigation
arrows. In a narrow window the History button is **▼**. Both lists are available
from the **Jump** menu and the command palette.

![Navigation history showing two visits to the same instruction and a preview of the current visit](../screenshots/bookmarks-history.png)

This example uses sample notes and visits. History lists the most recent jumps first
for the current session. **Current** marks the active history entry. **Back 2** and
**Forward 2** mean two navigation steps from that entry, even when a filter hides
intervening visits. Opening an earlier visit preserves the forward entries. A new
jump from there starts a new path.

- Filter by hexadecimal address, location name, section or bookmark note. Switch
  between **Bookmarks** and **History** to apply the same filter to either list.
- Click once or use the arrow keys to preview a location without navigating.
  **Page Up** and **Page Down** move through longer lists. Press **Escape** to close.
- Double-click or press **Enter** to open code in Disassembly or data in Hex View.
  Unmapped locations remain visible with navigation disabled.
- Choose **Bookmark…** to save a visit or **Edit note** to change or remove a
  bookmark. **Bookmark current** saves the workspace cursor when it differs from
  the preview. The editor returns you to the filtered list. Undo restores changes
  to bookmarks and their notes.

### Edit history

Open **Edit → Edit History** or **Windows → Analysis → Edit History**. You can
also press `Ctrl+Shift+U` / `Cmd+Shift+U` or enter `@Edit History` in the
command bar.

![Sample edit history with an overlay change selected and two undone edits](../screenshots/edit-history.png)

- Search for an edit, name, hexadecimal address or value. Choose **All**,
  **Applied** or **Undone** to narrow the list. **Current** marks the most
  recent applied edit.
- Click a row or use ↑ and ↓ to compare **Before** and **After** without
  changing the project or moving the address cursor. Long values use previews.
- **Undo last** and **Redo next** always move one step, even with a filter.
  To include several edits, select the last edit you want to undo or redo and
  check the count. Confirming includes every intervening edit, even those
  hidden by the filter. **Escape** cancels the confirmation.
- Making a new edit after undo clears the redo list. Saving preserves the
  project changes. Reopening starts a fresh history. Type and overlay edits
  stay local to the project during live collaboration.

### Annotations

Choose **Edit → Browse Annotations…**, run **Browse Annotations** from the
command palette, or press `Ctrl+Shift+A` (`Cmd+Shift+A` on macOS). Comments,
function tags and bookmarks appear in address order. Each has its own row,
even when several share an address.

![Sample annotations with a selected comment and its instruction preview](../screenshots/annotations.png)

- Filter by text, hexadecimal address, location name or section. Switch between
  **All**, **Comments**, **Tags** and **Bookmarks** to narrow the same search.
- Click or use the arrow keys to preview code or data without changing your
  navigation history. Press **Enter** or double-click to open the result in
  Disassembly or Hex View. Unmapped annotations remain editable.
- Press **F2** or click the edit button. **Enter** saves the edit and **Escape**
  cancels it. The browser keeps your filter, so a changed row can disappear
  from the results. **Remove** deletes the selected annotation. Clearing a
  comment removes it, while clearing a bookmark note keeps the bookmark.
- A tag rename affects only the selected function. You can undo it in one step
  after closing the browser. In a collaboration session, peers review the
  addition of the new tag and removal of the old one separately.

### Reading and annotating disassembly

![An instruction with a string preview, a comment and two outgoing reference records](../screenshots/disassembly-references.png)

Disassembly and Graph use the same colors for registers, numbers and memory size
qualifiers. Narrow panes hide the byte column. Hover over an instruction for the full
text and bytes. If it has one mapped destination, the preview can also show the
symbol, import library, string, comment and nearby code or data. Double-click to
follow that destination. **Alt+Left** returns to the source instruction.

- Click **in** or **out** beside an instruction, or press **X**, to see incoming and
  outgoing references at its address. In narrow panes, **X** shows the combined count.
  Counts include each reference type, so a read of a string can appear twice.
  Hover over a reference to preview it or click a mapped row to navigate.
- Press **;** or click the comment beside an instruction to edit it above the listing.
  **Enter** saves and **Escape** cancels. Clear the text and save to remove a comment.
  Changes support undo and redo. Compact panes show a semicolon in place of the comment.
- Click the address above the listing to copy it.

### Inspecting cross-references

Open **Windows → Code → Cross References**. **Function** shows incoming references
to the entry point and outgoing references from throughout the function. If the end
is unknown, Sleuthre stops at the next function or the segment boundary. **Address**
limits both directions to the selected address. Press **X** for a separate, searchable
window at that address.

- Choose **Incoming** or **Outgoing**, then narrow the results by type, symbol name or
  either hexadecimal address. The counts update as you filter. **Clear** resets the filters.
- **From** rows lead to the source. **To** rows lead to the target. The second line
  previews the source instruction when available. Hover for more detail.
- Use **↑** and **↓** to select a result without moving the cursor. **Enter** or a click
  opens code in Disassembly and data in Hex View. Unmapped destinations stay disabled.
  Right-click a mapped row to open either endpoint or copy its address.
- **Alt+Left** returns to the original location. **Escape** clears filters first, then
  closes the **X** window.

The [cross-reference example](../screenshots/cross-references.png) uses a sample
binary with a synthetic caller. The two rows for the same string show its read and
string classifications.

### Project search

Press **Ctrl+F** or **Cmd+F**, or click **Search** in the toolbar. **All** groups
case-insensitive matches by function, import, export and string. It also checks
import library names and recognizes mapped hexadecimal addresses. Choose a category
to narrow the results. Reopening search selects the previous query for replacement.

![A search for debug grouped into imports, exports and strings with a location preview](../screenshots/project-search.png)

The example includes synthetic exports and strings. The preview shows the selected
location, reference count and nearby instructions or bytes.

- Click once or press **↑** and **↓** to preview a match without changing the workspace
  cursor. **Page Up** and **Page Down** move through longer lists. Each page contains
  up to 500 matches. Use **Previous** and **Next** to change pages.
- Press **Enter**, double-click a result or use the **Open** button. Executable
  locations open in Disassembly. Strings, data and byte patterns open in Hex View.
  **Xrefs** opens references for the selected location. Unresolved imports stay visible
  with navigation disabled. **Escape** closes search.
- Choose **Hex pattern** to scan all mapped segments for space-separated byte pairs.
  Use `??` for one wildcard byte, as in `4F ?? 74 70`. Matches stay within a single
  segment. Opening one highlights the entire matched range in Hex View.
- Choose **Address** for an exact hexadecimal address with or without a `0x` prefix.

### Finding strings

Open **Windows → Data → Strings**. Type part of a value, a section name or a hexadecimal
address. Search ignores case and highlights matching text, including matches deep in a
long string. Combine **Referenced** with **ASCII**, **UTF-16 LE** or **UTF-16 BE** to
narrow the list. **Escape** or **Clear filters** resets the filters and keeps the sort.

Click a column heading to sort, then click again to reverse the order. **Len** counts
code units. **Xrefs** counts incoming reference records, so two classifications at one
instruction can contribute two references.

- Click the circle beside a string or press **↑** and **↓** to preview it without moving
  the code cursor. **Copy** copies the full original value. The preview also shows metadata
  hidden in narrow panes. In short panes, hover a row to read its excerpt.
- Click the address or value, or press **Enter**, to open the string in **Hex View**.
- Click the reference count or press **X** outside the search field to inspect references
  to the previewed string. Click the **From** address to open the first reference directly.
  **Alt+Left** returns to the string.

The [Strings panel example](../screenshots/strings-browser.png) includes synthetic entries
to illustrate mixed encodings.

### Browsing imports and exports

Search by name, hexadecimal address, library (Imports) or section (Exports).
Each tab keeps its own filters and sort order. **Referenced** limits the results
to symbols with incoming references. **Escape** clears the filters.

- Click a column heading to sort. Click **Xrefs** once to put the most referenced
  symbols first. With **Group by library** enabled, sorting applies within each library.
  Click a library to collapse it, or turn grouping off to sort across libraries.
- Click the circle beside a symbol or use **↑** and **↓** to preview it without moving
  the code cursor. Hover over the name or address for a location preview.
- Click a mapped name or address, or press **Enter**, to open Disassembly.
  Click the reference count or press **X** outside the search field to inspect references.
  Click **From** to visit the first reference. **Alt+Left** returns to the symbol.

Some binaries list dependencies without identifying which library supplies each import.
These entries show **Unknown library**. Symbols without a mapped address stay searchable
with navigation disabled.

The [Imports panel example](../screenshots/symbol-browser.png) includes synthetic entries
to illustrate library grouping.

### Structures and data types

Open **Windows → Data → Structures**. Filter the type list by kind or search
for a type name, field name, field type, enum variant, decimal enum value or
hexadecimal offset such as `+0x0004`. When a field or variant matches, the
browser expands it in the layout. In narrow panes the layout sits below the list.

![The Structures tab showing sample types and a field preview at an overlay address](../screenshots/structures.png)

The screenshot uses sample definitions and an illustrative overlay.

- Use **↑** and **↓** in the search box to select a type. Press **Enter** to
  move into its layout. Click a field or use the arrow keys to preview it.
  **Enter** collapses or expands the selection. **Show** opens a referenced
  type definition.
- The byte preview uses the first matching overlay, or the current workspace
  address when there is no overlay, plus the field offset. It shows up to 16
  bytes. Click the address to open Hex View. **Back** returns to the previous
  address.
- Double-click a field or variant, or press **F2** while it is expanded, to
  edit it inline. **Enter** saves and **Escape** cancels. Offsets accept decimal
  or `0x` hexadecimal. Field types include named types, pointers and arrays
  such as `char[16]`. Enum values use signed decimal integers.
- **+ New Struct** and **+ New Enum** create definitions. **+ Add Field** starts
  at the declared struct size or offset zero for a union. Edits can increase
  the declared size. Moving or removing a field preserves trailing padding.
  Removal requires confirmation. You can [undo or redo](#edit-history) changes
  to definitions, class details, fields and enum variants.

### Data Inspector

Open **Windows → Data → Data Inspector**. An overlay applies a struct or union
definition to a range of project bytes. It gives the range a label and shows
the current field values without rewriting any bytes.

![An example overlay with an expanded message header and a selected enum field](../screenshots/data-inspector.png)

The screenshot uses synthetic records. Values come from the project's memory
map and update after a byte edit or Undo. The inspector uses the same byte
order as Hex View, initially the project's byte order.

1. Choose **+ Add overlay** or **Apply overlay…** in Structures or Hex View.
   The editor starts at the cursor or the first selected byte. Choose a
   struct or union, enter the element count, and check the displayed range.
   The range must fit in one segment with available bytes. A blank label
   generates a name from the address.
2. Select an overlay and use the element number to move through a sequence
   of records. Click a nested struct, union or array to expand it. **↑** and
   **↓** select fields, **→** expands, and **←** collapses or moves to the
   parent. Offsets are relative to the current record.
3. Selecting a field highlights its bytes in Hex View. Double-click or press
   **Enter** to open that selection. **Follow pointer** opens a mapped
   destination. **Back** returns to the pointer field. Click the type name
   to open its definition in Structures.
4. In Hex View, **Inspect fields** reveals the field containing the current
   byte. Overlapping overlays prefer the current overlay. Union members are
   checked in definition order.

**Edit overlay** changes the address, label, type or count. **Remove…** asks
for confirmation. Overlay edits are saved with the project and support
[undo and redo](#edit-history). The inspector expands up to 16 levels and shows up to 16
bytes in the selected field preview.

### Hex View

Hex View displays 16, 8 or 4 bytes per row depending on the panel width. Hover over
a byte to highlight its counterpart in the other column. Click an ASCII character
to move the cursor without opening the byte editor.

![An 18-byte selection spanning two rows in Hex View with matching ASCII and numeric interpretations](../screenshots/hex-view.png)

- **Select** by dragging in either column, holding Shift while clicking another byte,
  or using Shift with the arrow keys. The toolbar shows the inclusive addresses and
  byte count. Arrow keys move one byte horizontally or one row vertically.
- **Copy hex** copies space-separated byte pairs. **Copy text** decodes the selection
  as UTF-8 and replaces invalid sequences. Both actions accept up to 1 MiB.
- **Find** searches the current segment. In **Hex** mode enter pairs such as
  `4F 75 74`, compact hex such as `4F7574`, or a wildcard such as `4F ?? 74`.
  **Text** matches the exact UTF-8 bytes. Use Enter or Shift+Enter in the search
  field to move forward or backward. Search wraps at the segment boundaries.
  The global `Ctrl+F` / `Cmd+F` shortcut still opens project search.
- **Interpret as** reads integers and a 32-bit float starting at the lowest selected
  address, including following bytes when needed. A dash means the segment ends
  before the value is complete. Switch byte order here without changing the project.
- **Edit** by clicking a hexadecimal byte, typing its replacement and pressing Enter.
  Escape cancels the edit. Use `Ctrl+Z` / `Cmd+Z` to undo an applied change.

## Comparing disassembly and pseudocode

Select an instruction and press **Shift+F5**, choose **View → Compare disassembly and pseudocode**,
or type `>compare` in the command bar. Sleuthre reuses an existing split. When it creates a split,
it places Pseudocode beside Disassembly or below it if space is limited.

![The selected call at 14000100B highlighted in Disassembly and on line 7 of Pseudocode](../screenshots/linked-code.png)

- Click an instruction to highlight the matching pseudocode. **No matching statement** means
  the decompiler has no mapping for that address.
- Click a mapped statement to reveal its instruction. If several instructions contributed to
  the statement, Sleuthre keeps the current one when possible and otherwise selects the first.
- With Disassembly or Graph visible, double-click a linked name in a mapped statement to follow the
  reference. Press **Alt+Left** to return. When Pseudocode is shown alone, a single click
  still follows the link.

### Checking an argument or register value

Click a recovered register argument in Pseudocode to select the instruction that supplied it.
**Arguments** links the call site and register definition when either is selected. A call may
have other arguments the decompiler could not recover.

Select an instruction that assigns one register and choose **Value preview**. Enter a hexadecimal
value without the `0x` prefix, then click **Preview**. The temporary view lists up to 16 local
uses, including call arguments, with instruction links. **Clear** discards the assumption.
The preview uses the intermediate representation's register widths and stops at control transfers,
branch targets or unknown effects. It leaves the project and canonical pseudocode unchanged.

### Reviewing changed fields

In **Inference Evidence**, expand a candidate marked **Evidence changed**. Compare the previous
accesses with the current sites, sizes and read/write directions. Mixed widths and overlapping
fields are marked for inspection. Reanalysis preserves an existing type when evidence changes.
To materialize the revised layout separately, choose a new type name before accepting.

### Adding the control-flow graph

Choose **View → Compare with graph** or type `>compare with graph` in the command bar.
If Disassembly and Pseudocode are already open together, click **Add graph** in Pseudocode.
The [three-pane layout](../screenshots/shared-graph.png) keeps the same instruction selected
across all three views.

Click an instruction inside a block to select it, or click the block header to select its
first instruction. This leaves navigation history unchanged. Double-click an instruction
with a single mapped target or press **Enter** in Graph to follow it.

Graph scrolls to the selected instruction when needed. After scrolling away, click **Locate**
to find it again. **Outside graph** means the selected address is absent
from the current graph. In narrow panes, **Layout** contains the layout, edge label and minimap
controls.

### Navigating a graph

Graph and Call Graph keep separate pan and zoom settings. Drag the background or scroll to pan.
Pinch or hold **Ctrl** or **Cmd** while scrolling to zoom around the pointer. The **−** and
**+** buttons zoom around the center of the pane. **Reset** returns to 100% and the initial
position. **Fit** shows the entire graph, up to 300% zoom. Below 40%, the graph switches
to a block overview. Click a block to read it at 100% without moving the instruction cursor.
In Graph, **Locate** returns to the selected instruction and restores 100% from the overview.

The minimap outlines the visible area and marks the selected block with a dot. Click a
location or drag across the map to center the view there without changing the selection.
The map stays in its corner until it would cover a block, then moves or hides.

Follow the arrows from top to bottom. Branches that rejoin meet below both paths.
Long jumps run around the outside of the graph. Magenta arrows lead back to earlier
rows or to the same block. Hover a block to emphasize its incoming and outgoing paths.
With **Edge labels** enabled, click **T** (taken) or **F** (fallthrough) to select the
destination block. Hover either letter to preview the destination address.
The [branch and loop example](../screenshots/graph-branches.png) shows these controls
on a synthetic function.

In Graph, click the chevron beside a block title to fold or reopen its instructions.
**Expand all** opens every folded block. Selecting a hidden instruction in another pane or
clicking **Locate** reopens its block. Folds clear when you switch functions.

![Graph at 130% zoom with the second block folded and the minimap in the lower right](../screenshots/graph-navigation.png)

## Opening and saving work

The welcome screen lists up to eight recent projects and eight recovery copies. Hover over
a filename to check its full path. The lists and display settings are stored locally in
`~/.sleuthre/workspace.json`. Sleuthre only opens a listed file when you select it.

A dot in the title and **Unsaved changes** in the status bar indicate edits. Closing the
window or opening another project prompts you to save, discard or cancel. If a save fails,
cancel the switch and use **File → Save Project As…** with an unused filename.

Every five minutes, autosave checks for edits since the last write. It updates a named project
or writes a recovery copy for an edited binary. Navigation alone leaves the file and its
revision unchanged. Use **Save Project** to keep a new view address or choose a permanent
filename for a recovery copy.
See [Project format](project-format.md#saving) for file locations and revision checks.

## Menus

### File

| Item | Action |
|---|---|
| **Open Binary…** | Load ELF, PE, or Mach-O and analyze it |
| **Open Raw Image…** | Choose a file, then map regions before analysis |
| **Save Project** | Update the open project or choose a filename on first save |
| **Save Project As…** | Save to a new `.slre` filename |
| **Load Project…** | Open a saved `.slre` project |
| **Review JSONL merge…** | Three-way merge using ancestor and incoming JSONL exports |
| **Review changes…** | Approve or reject pending proposals and view decision history |
| **Import Symbols…** | Preview and apply UTF-8 MAP, IDC, CSV, or text files up to 16 MiB and 250,000 lines |
| **Quit** | Close the application |

### Edit

| Item | Shortcut | Action |
|---|---|---|
| **Undo** | `Ctrl+Z` / `Cmd+Z` | Undo the last project edit |
| **Redo** | `Ctrl+Shift+Z` / `Cmd+Shift+Z` | Reapply the next undone edit |
| **Edit History** | `Ctrl+Shift+U` / `Cmd+Shift+U` | [Preview edits and undo or redo a range](#edit-history) |
| **Rename** | `N` | Rename the function containing the selected instruction |
| **Comment** | `;` | Add or edit a comment at the selected address |
| **Browse Annotations…** | `Ctrl+Shift+A` / `Cmd+Shift+A` | [Find and edit comments, tags and bookmarks](#annotations) |

### Jump

| Item | Shortcut | Action |
|---|---|---|
| **Go to Address** | `Ctrl+G` / `Cmd+G` | Open the command bar for an address or function name |
| **Bookmark** | `Ctrl+D` / `Cmd+D` | Add or edit a bookmark at the selected address |
| **Browse Bookmarks…** | `Ctrl+Shift+D` / `Cmd+Shift+D` | [Find bookmarks and edit notes](#bookmarks-and-history) |
| **Navigation History…** | `Ctrl+Shift+H` / `Cmd+Shift+H` | [Preview and revisit previous jumps](#bookmarks-and-history) |

### Search

| Item | Shortcut | Action |
|---|---|---|
| **Search…** | `Ctrl+F` / `Cmd+F` | [Search the project](#project-search) for names, strings, byte patterns and addresses |

### View

- **Focus Mode (F11)** — [maximize the active view](#focus-mode) and restore the previous layout.
- **Pseudocode (F5)** — decompile the selected function.
- **Compare disassembly and pseudocode (Shift+F5)** — open both views with a shared selection.
- **Compare with graph** — show Disassembly, Graph and Pseudocode together.
- **Theme** — Dark, Light, or Solarized.
- **AI Naming Heuristics** — run the local naming heuristics.
- **Re-Analyze…** — choose pipeline stages to re-run. See [debug symbol extraction](../how-to/use-debug-symbols.md#automatic-extraction) for source requirements.

### Debugger

- **Open debugger panel** — focus or open the Debugger tab.

### Plugins

- **Run Analysis Passes** — run the built-in Rust passes and show findings.
- **Show Findings** — reopen the findings window.

### Tools

- **Plugins → Reload from disk** — rescan `~/.sleuthre/plugins/` for `.rhai` files.
- **Plugins → Run: name** — execute a discovered plugin.
- **Start Collab Server…** — open the local broadcast dialog.
- **Stop Collab Server** — stop broadcasting.

### Windows

**Switch View…** opens the [quick view switcher](#quick-view-switcher).
**Reopen Closed View** [restores the last closed tab](#reopen-a-closed-view).
**Pin Active Tab** [protects the active tab from closing](#pinned-tabs).
**Split Right**, **Split Below** and **Move to Another Pane** [rearrange the active tab](#split-and-move-tabs).
**Swap Panes** and **Equalize Pane Sizes** [rearrange whole panes](#swap-and-resize-panes).
**Close Tabs** [closes several tabs in the active pane](#close-multiple-tabs).
Views are grouped under **Code**, **Data**, **Analysis**, **Files** and **Debugging**.
For example, choose **Windows → Code → Graph** or **Windows → Analysis → Triage**.

### Help

Shows the version, a short description, and the shortcut list.

## Keyboard shortcuts

Shortcuts are active only when no modal dialog is open. Plain-key shortcuts are also suppressed
while a text field has focus.

| Key | Action |
|---|---|
| `Ctrl+O` / `Cmd+O` | Open binary |
| `Ctrl+S` / `Cmd+S` | Save project |
| `Ctrl+Shift+S` / `Cmd+Shift+S` | Save project as |
| `Ctrl+Tab` | [Switch to the previous view](#quick-view-switcher) or hold Ctrl to cycle |
| `Ctrl+Shift+Tab` | Cycle views backward |
| `Ctrl+Shift+T` / `Cmd+Shift+T` | [Reopen the last closed view](#reopen-a-closed-view) |
| `F11` | Toggle [Focus Mode](#focus-mode) |
| `F5` | Decompile the selected function |
| `Shift+F5` | Compare disassembly and pseudocode |
| `Space` | Switch between Disassembly and Graph at the selected instruction |
| `Enter` | Follow the selected instruction’s target in Disassembly or Graph |
| `G` | Open the command bar in a loaded project |
| `N` | Rename the selected function |
| `;` | Comment at the selected address |
| `X` | Show incoming and outgoing references at the selected address |
| `Ctrl+G` / `Cmd+G` | Go to address |
| `Ctrl+P` / `Cmd+P` | Command palette |
| `Ctrl+F` / `Cmd+F` | Search |
| `Ctrl+D` / `Cmd+D` | Bookmark |
| `Ctrl+Shift+A` / `Cmd+Shift+A` | Browse annotations |
| `Ctrl+Shift+D` / `Cmd+Shift+D` | Browse bookmarks |
| `Ctrl+Shift+H` / `Cmd+Shift+H` | Navigation history |
| `Ctrl+1` / `Cmd+1` | Analysis layout |
| `Ctrl+2` / `Cmd+2` | Debugging layout |
| `Ctrl+3` / `Cmd+3` | Data inspection layout |
| `Ctrl+Shift+U` / `Cmd+Shift+U` | Edit history |
| `Ctrl+Z` / `Cmd+Z` | Undo |
| `Ctrl+Shift+Z` / `Cmd+Shift+Z` | Redo |
| `Alt+Left` | Navigate back |
| `Alt+Right` | Navigate forward |

On macOS, egui maps the command modifier to `Cmd`; on Windows and Linux it maps to `Ctrl`.

## Command bar

Press `G` in a project or `Ctrl+G` / `Cmd+G` to open the command bar. Search by
hexadecimal address, function, import, export, or string. Use `↑` and `↓` or move
the pointer over a result to preview its location without changing the selection.
Press `Enter` or click to navigate. Press `Esc` to cancel.

Use `#string:` or `#import:` to limit the results. String results open in **Hex View**.
Use `>` for commands or `@` for views. For example, `@graph` and `view graph` find graph views.

## Output panel and console

The bottom panel shows analysis messages, script output, and a command line. Press **Enter** to run
a command.

| Command | Action |
|---|---|
| `help` | List console commands |
| `g <addr>`, `goto <addr>` | Jump to an address, parsed as hexadecimal |
| `rename <addr> <name>` | Rename a function (the name is one token) |
| `comment <addr> <text>` | Add or replace a comment |
| `list`, `ls` | List the first 10 functions |
| `script <expr>` | Evaluate a Rhai expression |
| `run [path]`, `load [path]` | Run a Rhai script file |

The command line normalizes `(`, `)`, and `,` to spaces before parsing, so function calls with
parentheses do not work through `script`. Use **Run Script…** or `run <path>` for full Rhai source.
See [Plugin and console scripting](plugin-api.md).

## Related

- [Your first analysis](../tutorials/first-analysis.md)
- [Plugin and console scripting](plugin-api.md)
- [Connect a debugger](../how-to/connect-a-debugger.md)
