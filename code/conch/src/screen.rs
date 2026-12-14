//! Chapter 8: a small screen, for `conch drive`. It keeps a grid of
//! characters and applies the commonest escape sequences a full-screen
//! program sends (move the cursor, clear, scroll), so a recorded session
//! can be printed as the screen a person would have seen. Colours and
//! other looks are dropped; sequences it does not know are counted.
//!
//! Learning code: not audited, never for real secrets.

#[derive(Clone)]
struct Grid {
    cells: Vec<Vec<char>>,
}

pub struct Screen {
    pub cols: usize,
    pub rows: usize,
    grid: Grid,
    /// The main screen, kept while a program uses the alternate one.
    saved_grid: Option<Grid>,
    row: usize,
    col: usize,
    saved_cursor: (usize, usize),
    /// The scrolling region, top and bottom rows (inclusive).
    top: usize,
    bottom: usize,
    /// xterm's deferred wrap: a character in the last column wraps only
    /// when the next one comes.
    wrap_next: bool,
    state: State,
    params: String,
    utf8: Vec<u8>,
    /// Escape sequences this screen does not apply.
    pub skipped: usize,
}

#[derive(PartialEq)]
enum State {
    Text,
    Esc,
    Csi,
    /// OSC and DCS strings: skipped up to BEL or ESC \.
    Str,
    StrEsc,
    /// ESC ( and friends: one more byte names a character set.
    Charset,
}

impl Screen {
    pub fn new(cols: usize, rows: usize) -> Screen {
        Screen {
            cols,
            rows,
            grid: Grid::blank(cols, rows),
            saved_grid: None,
            row: 0,
            col: 0,
            saved_cursor: (0, 0),
            top: 0,
            bottom: rows - 1,
            wrap_next: false,
            state: State::Text,
            params: String::new(),
            utf8: Vec::new(),
            skipped: 0,
        }
    }

    /// A new window size: the grid is cut or padded, as xterm does.
    pub fn resize(&mut self, cols: usize, rows: usize) {
        self.grid.fit(cols, rows);
        if let Some(g) = self.saved_grid.as_mut() {
            g.fit(cols, rows);
        }
        (self.cols, self.rows) = (cols, rows);
        (self.top, self.bottom) = (0, rows - 1);
        self.row = self.row.min(rows - 1);
        self.col = self.col.min(cols - 1);
        self.wrap_next = false;
    }

    pub fn feed(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.byte(b);
        }
    }

    /// The screen's lines, without trailing spaces.
    pub fn lines(&self) -> Vec<String> {
        let line = |r: &Vec<char>| r.iter().collect::<String>();
        let lines = self.grid.cells.iter().map(line);
        lines.map(|l| l.trim_end().to_string()).collect()
    }

    fn byte(&mut self, b: u8) {
        match self.state {
            State::Text => self.text(b),
            State::Esc => self.escape(b),
            State::Csi => {
                if (0x40..=0x7e).contains(&b) {
                    self.state = State::Text;
                    let p = std::mem::take(&mut self.params);
                    self.csi(&p, b as char);
                } else {
                    self.params.push(b as char);
                }
            }
            State::Str => match b {
                0x07 => self.state = State::Text,
                0x1b => self.state = State::StrEsc,
                _ => {}
            },
            State::StrEsc => self.state = State::Text,
            State::Charset => self.state = State::Text,
        }
    }

    fn text(&mut self, b: u8) {
        match b {
            0x1b => self.state = State::Esc,
            b'\r' => (self.col, self.wrap_next) = (0, false),
            b'\n' | 0x0b | 0x0c => self.line_feed(),
            0x08 => {
                self.col = self.col.saturating_sub(1);
                self.wrap_next = false;
            }
            b'\t' => self.col = ((self.col / 8 + 1) * 8).min(self.cols - 1),
            0..=0x1f | 0x7f => {} // BEL and the other controls
            0x80.. => {
                // UTF-8: gather the bytes of one character
                self.utf8.push(b);
                if let Ok(s) = std::str::from_utf8(&self.utf8) {
                    let c = s.chars().next().unwrap_or(' ');
                    self.utf8.clear();
                    self.put(c);
                } else if self.utf8.len() >= 4 {
                    self.utf8.clear();
                    self.put('?');
                }
            }
            _ => self.put(b as char),
        }
    }

    fn put(&mut self, c: char) {
        if self.wrap_next {
            self.col = 0;
            self.line_feed();
            self.wrap_next = false;
        }
        self.grid.cells[self.row][self.col] = c;
        if self.col + 1 == self.cols {
            self.wrap_next = true;
        } else {
            self.col += 1;
        }
    }

    fn line_feed(&mut self) {
        if self.row == self.bottom {
            self.scroll_up(1);
        } else if self.row + 1 < self.rows {
            self.row += 1;
        }
    }

    fn scroll_up(&mut self, n: usize) {
        for _ in 0..n {
            self.grid.cells.remove(self.top);
            let blank = vec![' '; self.cols];
            self.grid.cells.insert(self.bottom, blank);
        }
    }

    fn scroll_down(&mut self, n: usize) {
        for _ in 0..n {
            self.grid.cells.remove(self.bottom);
            self.grid.cells.insert(self.top, vec![' '; self.cols]);
        }
    }

    fn escape(&mut self, b: u8) {
        self.state = State::Text;
        match b {
            b'[' => self.state = State::Csi,
            b']' | b'P' | b'_' | b'^' => self.state = State::Str,
            b'(' | b')' | b'*' | b'+' => self.state = State::Charset,
            b'7' => self.saved_cursor = (self.row, self.col),
            b'8' => (self.row, self.col) = self.saved_cursor,
            b'D' => self.line_feed(),
            b'E' => {
                self.col = 0;
                self.line_feed();
            }
            b'M' => {
                if self.row == self.top {
                    self.scroll_down(1);
                } else {
                    self.row = self.row.saturating_sub(1);
                }
            }
            b'c' => *self = Screen::new(self.cols, self.rows),
            b'=' | b'>' => {} // keypad modes: nothing to draw
            _ => self.skipped += 1,
        }
    }

    fn csi(&mut self, params: &str, f: char) {
        self.wrap_next = false;
        let private = params.starts_with(['?', '>', '<', '=']);
        let nums: Vec<usize> = params
            .trim_start_matches(['?', '>', '<', '='])
            .split(';')
            .map(|s| s.parse().unwrap_or(0))
            .collect();
        let n = |i: usize| nums.get(i).copied().filter(|&v| v > 0).unwrap_or(1);
        let last_row = self.rows - 1;
        let last_col = self.cols - 1;
        match (private, f) {
            (false, 'A') => self.row = self.row.saturating_sub(n(0)),
            (false, 'B') => self.row = (self.row + n(0)).min(last_row),
            (false, 'C') => self.col = (self.col + n(0)).min(last_col),
            (false, 'D') => self.col = self.col.saturating_sub(n(0)),
            (false, 'E') => {
                self.row = (self.row + n(0)).min(last_row);
                self.col = 0;
            }
            (false, 'F') => {
                self.row = self.row.saturating_sub(n(0));
                self.col = 0;
            }
            (false, 'G') => self.col = (n(0) - 1).min(last_col),
            (false, 'd') => self.row = (n(0) - 1).min(last_row),
            (false, 'H') | (false, 'f') => {
                self.row = (n(0) - 1).min(last_row);
                self.col = (n(1) - 1).min(last_col);
            }
            (false, 'J') => self.erase_display(nums[0]),
            (false, 'K') => self.erase_line(nums[0]),
            (false, 'X') => {
                let end = (self.col + n(0)).min(self.cols);
                self.grid.cells[self.row][self.col..end].fill(' ');
            }
            (false, 'P') => {
                let row = &mut self.grid.cells[self.row];
                for _ in 0..n(0).min(self.cols - self.col) {
                    row.remove(self.col);
                    row.push(' ');
                }
            }
            (false, '@') => {
                let row = &mut self.grid.cells[self.row];
                for _ in 0..n(0).min(self.cols - self.col) {
                    row.insert(self.col, ' ');
                    row.pop();
                }
            }
            (false, 'L') | (false, 'M') => {
                if (self.top..=self.bottom).contains(&self.row) {
                    let top = self.top;
                    self.top = self.row;
                    if f == 'L' {
                        self.scroll_down(n(0));
                    } else {
                        self.scroll_up(n(0));
                    }
                    self.top = top;
                }
            }
            (false, 'S') => self.scroll_up(n(0)),
            (false, 'T') => self.scroll_down(n(0)),
            (false, 'r') => {
                let bottom = nums.get(1).copied().filter(|&v| v > 0);
                self.top = (n(0) - 1).min(last_row);
                self.bottom =
                    bottom.map_or(last_row, |b| (b - 1).min(last_row));
                (self.row, self.col) = (0, 0);
            }
            (false, 's') => self.saved_cursor = (self.row, self.col),
            (false, 'u') => (self.row, self.col) = self.saved_cursor,
            (true, 'h') | (true, 'l') => {
                let on = f == 'h';
                for &mode in &nums {
                    if mode == 1049 || mode == 47 || mode == 1047 {
                        self.alternate(on);
                    }
                }
            }
            // colours, modes, queries: nothing to draw
            (_, 'm') | (_, 'h') | (_, 'l') | (_, 'n') | (_, 'c') => {}
            (_, 't') | (_, 'q') | (_, 'p') | (_, 'u') => {}
            _ => self.skipped += 1,
        }
    }

    fn erase_display(&mut self, how: usize) {
        let (r, c) = (self.row, self.col);
        match how {
            0 => {
                self.grid.cells[r][c..].fill(' ');
                for row in &mut self.grid.cells[r + 1..] {
                    row.fill(' ');
                }
            }
            1 => {
                for row in &mut self.grid.cells[..r] {
                    row.fill(' ');
                }
                self.grid.cells[r][..=c].fill(' ');
            }
            _ => {
                for row in &mut self.grid.cells {
                    row.fill(' ');
                }
            }
        }
    }

    fn erase_line(&mut self, how: usize) {
        let (r, c) = (self.row, self.col);
        match how {
            0 => self.grid.cells[r][c..].fill(' '),
            1 => self.grid.cells[r][..=c].fill(' '),
            _ => self.grid.cells[r].fill(' '),
        }
    }

    /// The alternate screen (vim, top): the main screen is kept and
    /// comes back unchanged when the program leaves.
    fn alternate(&mut self, on: bool) {
        if on && self.saved_grid.is_none() {
            let blank = Grid::blank(self.cols, self.rows);
            self.saved_grid = Some(std::mem::replace(&mut self.grid, blank));
            self.saved_cursor = (self.row, self.col);
        } else if !on && let Some(g) = self.saved_grid.take() {
            self.grid = g;
            (self.row, self.col) = self.saved_cursor;
        }
    }
}

impl Grid {
    fn blank(cols: usize, rows: usize) -> Grid {
        Grid {
            cells: vec![vec![' '; cols]; rows],
        }
    }

    fn fit(&mut self, cols: usize, rows: usize) {
        self.cells.resize(rows, vec![' '; cols]);
        for row in &mut self.cells {
            row.resize(cols, ' ');
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn screen_draws_and_clears() {
        let mut s = Screen::new(10, 3);
        s.feed(b"Sanwer\r\nledger");
        assert_eq!(s.lines(), ["Sanwer", "ledger", ""]);
        s.feed(b"\x1b[1;3HXY\x1b[2;1H\x1b[K");
        assert_eq!(s.lines(), ["SaXYer", "", ""]);
        s.feed(b"\x1b[?1049h\x1b[H\x1b[2Jtop");
        assert_eq!(s.lines(), ["top", "", ""]);
        s.feed(b"\x1b[?1049l");
        assert_eq!(s.lines(), ["SaXYer", "", ""]);
        s.feed(b"\x1b[3;1H1\r\n2\r\n3");
        assert_eq!(s.lines(), ["1", "2", "3"]);
        assert_eq!(s.skipped, 0);
    }
}
