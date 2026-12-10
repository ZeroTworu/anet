use rand::Rng;

/// Максимальный резерв MTU в QUIC под случайный диапазон паддинга (`PaddingSpec::Range`),
/// чтобы полноразмерные bulk-пакеты получали случайный разброс длин без IP-фрагментации.
pub const MAX_RANGE_PADDING_MTU_HEADROOM: usize = 48;

/// Спецификация паддинга из `[stealth]`:
/// - `Disabled`: `"0"` / `"0..0"` / `0` / `""` — паддинг отключён;
/// - `Step(n)`: одиночное число `"64"` / `64` — классическое выравнивание длины до кратного `n`;
/// - `Range { min, max }`: диапазон `"0..96"` / `"16..64"` / `"0-96"` — случайный анти-фингерпринт
///   паддинг в диапазоне `[min..=max]` байт.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PaddingSpec {
    #[default]
    Disabled,
    Step(u16),
    Range { min: u16, max: u16 },
}

impl From<u16> for PaddingSpec {
    #[inline]
    fn from(step: u16) -> Self {
        if step == 0 {
            Self::Disabled
        } else {
            Self::Step(step)
        }
    }
}

impl PaddingSpec {
    /// Разбирает строку или число из конфига (`"0"`, `"64"`, `"0..96"`, `"16-64"`).
    pub fn parse(raw: &str) -> Self {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed == "0" {
            return Self::Disabled;
        }

        if let Some((a, b)) = trimmed
            .split_once("..")
            .or_else(|| trimmed.split_once('-'))
        {
            if let (Ok(x), Ok(y)) = (a.trim().parse::<u64>(), b.trim().parse::<u64>()) {
                let lo = x.min(y).min(u64::from(u16::MAX)) as u16;
                let hi = x.max(y).min(u64::from(u16::MAX)) as u16;
                if hi == 0 {
                    return Self::Disabled;
                }
                return Self::Range { min: lo, max: hi };
            }
            return Self::Disabled;
        }

        match trimmed.parse::<u64>() {
            Ok(0) | Err(_) => Self::Disabled,
            Ok(v) => Self::Step(v.min(u64::from(u16::MAX)) as u16),
        }
    }

    #[inline]
    pub const fn is_enabled(self) -> bool {
        !matches!(self, Self::Disabled)
    }

    /// Верхняя оценка размера добавляемого паддинга (для предвыделения буферов).
    #[inline]
    pub const fn max_padding(self) -> usize {
        match self {
            Self::Disabled => 0,
            Self::Step(s) => s.saturating_sub(1) as usize,
            Self::Range { max, .. } => max as usize,
        }
    }

    /// Резерв MTU для QUIC при активном случайном диапазоне (`Range`).
    /// При отключённом паддинге (`Disabled`) или классическом шаге (`Step`) резерв равен `0`,
    /// чтобы не урезать доступный MTU без необходимости.
    #[inline]
    pub const fn mtu_headroom(self) -> usize {
        match self {
            Self::Disabled | Self::Step(_) => 0,
            Self::Range { max, .. } => {
                let m = max as usize;
                if m > MAX_RANGE_PADDING_MTU_HEADROOM {
                    MAX_RANGE_PADDING_MTU_HEADROOM
                } else {
                    m
                }
            }
        }
    }

    /// Вычисляет безопасный размер паддинга с ограничением потолка `mtu_limit` (например `PADDING_MTU`).
    #[inline]
    pub fn calculate_bounded(self, base_wire_len: usize, mtu_limit: usize) -> u16 {
        let max_room = mtu_limit.saturating_sub(base_wire_len);
        if max_room == 0 {
            return 0;
        }
        match self {
            Self::Disabled => 0,
            Self::Step(step) => {
                let pad = calculate_padding_needed(base_wire_len, step);
                if usize::from(pad) > max_room {
                    0
                } else {
                    pad
                }
            }
            Self::Range { min, max } => {
                let hi = max_room.min(usize::from(max)) as u16;
                if hi == 0 {
                    return 0;
                }
                let lo = min.min(hi);
                if lo == hi {
                    lo
                } else {
                    rand::thread_rng().gen_range(lo..=hi)
                }
            }
        }
    }

    /// Вычисляет размер паддинга без жёсткого потолка MTU (например, для Protobuf-сообщений хендшейка).
    #[inline]
    pub fn calculate_unbounded(self, current_len: usize) -> u16 {
        match self {
            Self::Disabled => 0,
            Self::Step(step) => calculate_padding_needed(current_len, step),
            Self::Range { min, max } => {
                if min == max {
                    min
                } else {
                    rand::thread_rng().gen_range(min..=max)
                }
            }
        }
    }
}

/// Рассчитывает, сколько байт нужно добавить, чтобы `current_len` стало кратным `step`.
pub fn calculate_padding_needed(current_len: usize, step: u16) -> u16 {
    if step == 0 {
        return 0;
    }
    let step = step as usize;

    // Округляем вверх: ((x + step - 1) / step) * step
    let target = ((current_len + step - 1) / step) * step;

    target.saturating_sub(current_len) as u16
}

/// Генерирует вектор случайных байт для Protobuf (где паддинг виден или просто XOR-ен).
pub fn generate_random_padding(needed: u16) -> Vec<u8> {
    if needed == 0 {
        return Vec::new();
    }
    let mut rng = rand::thread_rng();
    let mut buf = vec![0u8; needed as usize];
    rng.fill(&mut buf[..]);
    buf
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn padding_spec_parses_single_step_and_ranges() {
        assert_eq!(PaddingSpec::parse(""), PaddingSpec::Disabled);
        assert_eq!(PaddingSpec::parse("0"), PaddingSpec::Disabled);
        assert_eq!(PaddingSpec::parse("0..0"), PaddingSpec::Disabled);
        assert_eq!(PaddingSpec::parse("64"), PaddingSpec::Step(64));
        assert_eq!(
            PaddingSpec::parse("0..96"),
            PaddingSpec::Range { min: 0, max: 96 }
        );
        assert_eq!(
            PaddingSpec::parse("64..16"),
            PaddingSpec::Range { min: 16, max: 64 }
        );
        assert_eq!(
            PaddingSpec::parse("8-32"),
            PaddingSpec::Range { min: 8, max: 32 }
        );
        assert_eq!(PaddingSpec::Disabled.mtu_headroom(), 0);
        assert_eq!(PaddingSpec::Step(64).mtu_headroom(), 0);
        assert_eq!(PaddingSpec::Range { min: 0, max: 32 }.mtu_headroom(), 32);
        assert_eq!(PaddingSpec::Range { min: 0, max: 96 }.mtu_headroom(), 48);
    }

    #[test]
    fn padding_spec_respects_mtu_limit() {
        assert_eq!(PaddingSpec::Disabled.calculate_bounded(100, 1450), 0);
        assert_eq!(PaddingSpec::Step(64).calculate_bounded(100, 1450), 28);
        assert_eq!(PaddingSpec::Step(64).calculate_bounded(1430, 1450), 0);

        let range = PaddingSpec::Range { min: 16, max: 96 };
        for _ in 0..32 {
            let p = range.calculate_bounded(200, 1450);
            assert!((16..=96).contains(&p));
        }
        // Когда места меньше min, зажимается к max_room
        assert_eq!(range.calculate_bounded(1440, 1450), 10);
        assert_eq!(range.calculate_bounded(1450, 1450), 0);
    }
}
