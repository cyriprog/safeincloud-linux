use super::{
    xml::{attr, children, flag, text},
    Expiration, ExpirationStatus,
};
use std::time::{SystemTime, UNIX_EPOCH};
use xmltree::Element;

const EXPIRING_WITHIN_DAYS: i64 = 30;
pub(super) const MILLIS_PER_DAY: i64 = 86_400_000;

pub(super) fn unix_time_millis() -> i64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(duration) => duration.as_millis().min(i64::MAX as u128) as i64,
        Err(error) => -(error.duration().as_millis().min(i64::MAX as u128) as i64),
    }
}

fn is_expiry_name(name: &str) -> bool {
    let name = name.to_lowercase();
    ["expir", "ablauf", "scade", "истеч", "истек", "vervalt"]
        .iter()
        .any(|needle| name.contains(needle))
}

fn numeric_component(value: &str) -> Option<u32> {
    let value = value.trim();
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

fn expiry_year(value: &str) -> Option<i32> {
    let value = value.trim();
    let year = numeric_component(value)? as i32;
    match value.len() {
        2 => Some(if year < 70 { year + 2000 } else { year + 1900 }),
        4 => Some(year),
        _ => None,
    }
}

fn days_in_month(year: i32, month: u32) -> Option<u32> {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => Some(31),
        4 | 6 | 9 | 11 => Some(30),
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => Some(29),
        2 => Some(28),
        _ => None,
    }
}

pub(super) fn expiry_at_end_of_day(year: i32, month: u32, day: u32) -> Option<i64> {
    if !(1970..=9999).contains(&year) || day == 0 || day > days_in_month(year, month)? {
        return None;
    }
    // SAFETY: every field of libc::tm admits a zero value.
    let mut local_date = unsafe { std::mem::zeroed::<libc::tm>() };
    local_date.tm_year = year.checked_sub(1900)?;
    local_date.tm_mon = i32::try_from(month.checked_sub(1)?).ok()?;
    local_date.tm_mday = i32::try_from(day).ok()?;
    local_date.tm_hour = 23;
    local_date.tm_min = 59;
    local_date.tm_sec = 59;
    local_date.tm_isdst = -1;
    // SAFETY: the validated date fields form a valid local broken-down time.
    let seconds = unsafe { libc::mktime(&mut local_date) };
    if seconds == -1 {
        return None;
    }
    i64::try_from(i128::from(seconds).checked_mul(1_000)?).ok()
}

fn month_first_locale() -> bool {
    ["LC_ALL", "LC_TIME", "LANG"]
        .iter()
        .find_map(|name| std::env::var(name).ok().filter(|locale| !locale.is_empty()))
        .and_then(|locale| {
            locale
                .split(['.', '@'])
                .next()
                .and_then(|locale| locale.rsplit(['_', '-']).next())
                .map(str::to_ascii_uppercase)
        })
        .is_some_and(|country| matches!(country.as_str(), "US" | "PH"))
}

fn parse_korean_expiry(value: &str) -> Option<(i32, u32, u32)> {
    let parts: Vec<_> = value.strip_suffix('.')?.split('.').map(str::trim).collect();
    if parts.len() != 3 || parts[0].len() != 2 {
        return None;
    }
    Some((
        expiry_year(parts[0])?,
        numeric_component(parts[1])?,
        numeric_component(parts[2])?,
    ))
}

pub(super) fn parse_expiry_date(value: &str, month_first: bool) -> Option<i64> {
    let value = value.trim();
    if value.len() == 4 && numeric_component(value).is_some() {
        let year = expiry_year(value)?;
        return expiry_at_end_of_day(year, 12, 31);
    }
    if let Some((year, month, day)) = parse_korean_expiry(value) {
        return expiry_at_end_of_day(year, month, day);
    }

    let parts: Vec<_> = value.split(['-', '/', '.']).map(str::trim).collect();
    match parts.as_slice() {
        [month, year] if matches!(year.len(), 2 | 4) => {
            let month = numeric_component(month)?;
            let year = expiry_year(year)?;
            expiry_at_end_of_day(year, month, days_in_month(year, month)?)
        }
        [year, month, day] if year.len() == 4 => expiry_at_end_of_day(
            expiry_year(year)?,
            numeric_component(month)?,
            numeric_component(day)?,
        ),
        [first, second, year] if matches!(year.len(), 2 | 4) => {
            let first = numeric_component(first)?;
            let second = numeric_component(second)?;
            let year = expiry_year(year)?;
            let day_month_order = {
                let day_month_valid = days_in_month(year, second)
                    .is_some_and(|last_day| (1..=last_day).contains(&first));
                let month_day_valid = days_in_month(year, first)
                    .is_some_and(|last_day| (1..=last_day).contains(&second));
                if day_month_valid {
                    true
                } else if month_day_valid {
                    false
                } else {
                    !month_first
                }
            };
            if day_month_order {
                expiry_at_end_of_day(year, second, first)
            } else {
                expiry_at_end_of_day(year, first, second)
            }
        }
        _ => None,
    }
}

pub(super) fn expiration_status(
    expires_at_millis: i64,
    now_millis: i64,
) -> Option<ExpirationStatus> {
    if expires_at_millis < now_millis {
        Some(ExpirationStatus::Expired)
    } else if expires_at_millis > now_millis
        && i128::from(expires_at_millis)
            < i128::from(now_millis) + i128::from(EXPIRING_WITHIN_DAYS * MILLIS_PER_DAY)
    {
        Some(ExpirationStatus::Expiring)
    } else {
        None
    }
}

pub(super) fn expiration_for_card(card: &Element, now_millis: i64) -> Option<Expiration> {
    let expires_at_millis = children(card, "field")
        .filter(|field| {
            if flag(field, "password") {
                return false;
            }
            match attr(field, "type").as_str() {
                "expiry" => true,
                "date" => is_expiry_name(&attr(field, "name")),
                _ => false,
            }
        })
        .filter_map(|field| parse_expiry_date(&text(field), month_first_locale()))
        .max()?;
    Some(Expiration {
        expires_at_millis,
        status: expiration_status(expires_at_millis, now_millis)?,
    })
}
