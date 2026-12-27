//! The order in which upstream's YAML library writes map keys.

use core::cmp::Ordering;
use std::iter::Peekable;

/// Compares keys the way go-yaml sorts them: numbers by value, and everything else before letters.
pub(crate) fn compare(left: &str, right: &str) -> Ordering {
    let (a, b) = (left.as_bytes(), right.as_bytes());
    let same = a.iter().zip(b).take_while(|(x, y)| x == y).count();
    if let (Some(x), Some(y)) = (a.get(same), b.get(same)) {
        // Nearly every pair of keys is decided here.
        if x.is_ascii_alphabetic() && y.is_ascii_alphabetic() {
            return x.cmp(y);
        }
    }
    compare_chars(left, right)
}

fn compare_chars(left: &str, right: &str) -> Ordering {
    let mut a = left.chars().peekable();
    let mut b = right.chars().peekable();
    // Whether the shared digits just before this point hold more than zeros.
    let mut in_number = false;
    loop {
        let (x, y) = match (a.peek().copied(), b.peek().copied()) {
            (Some(x), Some(y)) => (x, y),
            (x, y) => return x.is_some().cmp(&y.is_some()),
        };
        if x == y {
            in_number = x.is_ascii_digit() && (in_number || x != '0');
            a.next();
            b.next();
            continue;
        }
        return match (x.is_alphabetic(), y.is_alphabetic()) {
            (true, true) => x.cmp(&y),
            (true, false) => Ordering::Greater,
            (false, true) => Ordering::Less,
            (false, false) => {
                let start = i64::from(in_number && (x == '0' || y == '0'));
                take_number(&mut a, start)
                    .cmp(&take_number(&mut b, start))
                    .then(x.cmp(&y))
            }
        };
    }
}

/// Reads digits after `start`. Returns the value and the number of digits.
fn take_number(chars: &mut Peekable<impl Iterator<Item = char>>, start: i64) -> (i64, usize) {
    let mut value = start;
    let mut count = 0;
    while let Some(digit) = chars.next_if(char::is_ascii_digit) {
        let digit = digit.to_digit(10).map_or(0, i64::from);
        value = value.wrapping_mul(10).wrapping_add(digit);
        count += 1;
    }
    (value, count)
}

/// Sorts `items`, keeping equal ones in place.
///
/// The key order has cycles (`a1b` < `a2` < `a12` < `a1b`), on which the standard library's sorts
/// may panic. This merge sort always finishes.
pub(crate) fn sort<T: Copy>(items: &mut Vec<T>, compare: impl Fn(T, T) -> Ordering) {
    let mut run = 1;
    while run < items.len() {
        let mut merged = Vec::with_capacity(items.len());
        for pair in items.chunks(run * 2) {
            let (left, right) = pair.split_at(run.min(pair.len()));
            let mut left = left.iter().copied().peekable();
            let mut right = right.iter().copied().peekable();
            while let (Some(&x), Some(&y)) = (left.peek(), right.peek()) {
                if compare(y, x) == Ordering::Less {
                    merged.push(y);
                    right.next();
                } else {
                    merged.push(x);
                    left.next();
                }
            }
            merged.extend(left);
            merged.extend(right);
        }
        *items = merged;
        run *= 2;
    }
}

#[cfg(test)]
mod tests {
    use super::{compare, sort};

    fn sorted(keys: &str) -> String {
        let mut keys: Vec<&str> = keys.split(' ').collect();
        sort(&mut keys, compare);
        keys.join(" ")
    }

    #[test]
    fn orders_like_go_yaml() {
        assert_eq!(sorted("v10 v2 v1 v"), "v v1 v2 v10");
        assert_eq!(sorted("name _ a.b aB a-b A"), "_ A a-b a.b aB name");
        assert_eq!(sorted("a10 a100 a1 a01 a001"), "a1 a01 a001 a10 a100");
        assert_eq!(sorted("é z 1 -"), "- 1 z é");
    }

    #[test]
    fn finishes_on_cyclic_keys() {
        let keys = vec!["a1b a2 a12"; 50].join(" ");
        assert_eq!(sorted(&keys).split(' ').count(), 150);
    }
}
