use super::super::clearance::{ClearanceKey, ClientBinding};
use crate::config::{ChallengeType, DomainConfig, OfferedChallenges};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::aead::{Aad, MAX_TAG_LEN, NONCE_LEN, Nonce};

const SEALING_CONTEXT: &[u8] = b"ditchddos-captcha-v1\0";
const HEADER_BYTES: usize = 1 + 8 + 8;
const CHOICE_BYTES: usize = 4;
/// Longer than any token [`ClearanceKey::seal`] produces, so oversized input skips the base64 work.
const MAX_TOKEN_CHARS: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Answer {
    Click,
    Number(i8),
    Choice([u8; CHOICE_BYTES]),
    Balloons { seed: u32, count: u8 },
    Widget,
}

impl Answer {
    pub(super) const fn kind(self) -> ChallengeType {
        match self {
            Self::Click => ChallengeType::TotalBasic,
            Self::Number(_) => ChallengeType::Math,
            Self::Choice(_) => ChallengeType::Color,
            Self::Balloons { .. } => ChallengeType::Balloons,
            Self::Widget => ChallengeType::Turnstile,
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Click => 1,
            Self::Number(_) => 2,
            Self::Choice(_) => 3,
            Self::Balloons { .. } => 4,
            Self::Widget => 5,
        }
    }

    fn encode_into(self, out: &mut Vec<u8>) {
        match self {
            Self::Click | Self::Widget => {}
            Self::Number(number) => out.extend_from_slice(&number.to_be_bytes()),
            Self::Choice(choice) => out.extend_from_slice(&choice),
            Self::Balloons { seed, count } => {
                out.extend_from_slice(&seed.to_be_bytes());
                out.push(count);
            }
        }
    }

    fn decode(tag: u8, bytes: &[u8]) -> Option<Self> {
        match (tag, bytes) {
            (1, []) => Some(Self::Click),
            (2, [number]) => Some(Self::Number(number.cast_signed())),
            (3, choice) => Some(Self::Choice(choice.try_into().ok()?)),
            (4, [a, b, c, d, count]) => Some(Self::Balloons {
                seed: u32::from_be_bytes([*a, *b, *c, *d]),
                count: *count,
            }),
            (5, []) => Some(Self::Widget),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Session {
    pub(super) answer: Answer,
    pub(super) issued_at_ms: u64,
    pub(super) expires_at_ms: u64,
}

impl Session {
    pub(super) fn accepts_submission(
        &self,
        domain: &DomainConfig,
        offered: OfferedChallenges,
        now_ms: u64,
    ) -> bool {
        offered.contains(self.answer.kind())
            && now_ms < self.expires_at_ms
            && now_ms.saturating_sub(self.issued_at_ms) >= domain.challenge.min_solve_time_ms
    }

    fn encode(&self) -> Vec<u8> {
        let mut plain = Vec::with_capacity(HEADER_BYTES + 5 + MAX_TAG_LEN);
        plain.push(self.answer.tag());
        plain.extend_from_slice(&self.issued_at_ms.to_be_bytes());
        plain.extend_from_slice(&self.expires_at_ms.to_be_bytes());
        self.answer.encode_into(&mut plain);
        plain
    }

    fn decode(plain: &[u8]) -> Option<Self> {
        let (header, answer) = plain.split_at_checked(HEADER_BYTES)?;
        let (tag, times) = header.split_first()?;
        let (issued_at_ms, expires_at_ms) = times.split_at(8);
        Some(Self {
            answer: Answer::decode(*tag, answer)?,
            issued_at_ms: u64::from_be_bytes(issued_at_ms.try_into().ok()?),
            expires_at_ms: u64::from_be_bytes(expires_at_ms.try_into().ok()?),
        })
    }
}

impl ClearanceKey {
    /// The client's IP, domain, User-Agent and TLS stack go in as associated data rather than into
    /// the ciphertext, which is what makes a token impossible to open for any other client.
    /// `nonce` must be fresh randomness, used for no other token.
    pub(super) fn seal(
        &self,
        nonce: [u8; NONCE_LEN],
        binding: &ClientBinding<'_>,
        session: &Session,
    ) -> Option<String> {
        let aad = binding.signed_message(SEALING_CONTEXT, &[]);
        let mut sealed = session.encode();
        self.sealing_key()
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(aad),
                &mut sealed,
            )
            .ok()?;

        let mut token = Vec::with_capacity(NONCE_LEN + sealed.len());
        token.extend_from_slice(&nonce);
        token.append(&mut sealed);
        Some(URL_SAFE_NO_PAD.encode(token))
    }

    pub(super) fn open(&self, token: &str, binding: &ClientBinding<'_>) -> Option<Session> {
        if token.len() > MAX_TOKEN_CHARS {
            return None;
        }

        let mut token = URL_SAFE_NO_PAD.decode(token).ok()?;
        if token.len() < NONCE_LEN + MAX_TAG_LEN {
            return None;
        }
        let (nonce, sealed) = token.split_at_mut(NONCE_LEN);
        let nonce = Nonce::try_assume_unique_for_key(nonce).ok()?;

        let aad = binding.signed_message(SEALING_CONTEXT, &[]);
        let plain = self
            .sealing_key()
            .open_in_place(nonce, Aad::from(aad), sealed)
            .ok()?;
        Session::decode(plain)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::DitchConfig;

    const NOW_MS: u64 = 1_800_000_000_000;

    fn key_from(secret: &str) -> ClearanceKey {
        let config = DitchConfig {
            server_secret_key: secret.to_string(),
            ..DitchConfig::default()
        };
        ClearanceKey::from_config(&config).expect("strong secret")
    }

    fn key() -> ClearanceKey {
        key_from("0123456789abcdef0123456789abcdef")
    }

    fn binding() -> ClientBinding<'static> {
        ClientBinding {
            ip: "203.0.113.7".parse().expect("ip"),
            domain: "example.com",
            user_agent: b"Mozilla/5.0 Chrome/130.0",
            tls_stack: "8daaf6152771_02713d6af862",
        }
    }

    fn session(answer: Answer) -> Session {
        Session {
            answer,
            issued_at_ms: NOW_MS,
            expires_at_ms: NOW_MS + 60_000,
        }
    }

    fn nonce() -> [u8; NONCE_LEN] {
        let mut nonce = [0; NONCE_LEN];
        ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut nonce)
            .expect("random");
        nonce
    }

    fn token() -> String {
        key()
            .seal(nonce(), &binding(), &session(Answer::Number(-7)))
            .expect("sealed")
    }

    #[test]
    fn every_answer_survives_sealing() {
        for answer in [
            Answer::Click,
            Answer::Number(-39),
            Answer::Number(80),
            Answer::Choice([1, 2, 3, 4]),
            Answer::Balloons {
                seed: u32::MAX,
                count: 6,
            },
            Answer::Widget,
        ] {
            let token = key()
                .seal(nonce(), &binding(), &session(answer))
                .expect("sealed");

            assert_eq!(key().open(&token, &binding()), Some(session(answer)));
            assert!(token.len() <= MAX_TOKEN_CHARS, "{}", token.len());
        }
    }

    #[test]
    fn a_token_is_form_safe_and_hides_its_answer() {
        let first = token();

        assert!(
            first
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        );
        assert_ne!(first, token(), "each seal uses a new nonce");
    }

    #[test]
    fn a_token_opens_only_for_the_client_it_was_issued_to() {
        let token = token();

        for other in [
            ClientBinding {
                ip: "203.0.113.8".parse().expect("ip"),
                ..binding()
            },
            ClientBinding {
                domain: "other.example.com",
                ..binding()
            },
            ClientBinding {
                user_agent: b"python-requests/2.32",
                ..binding()
            },
            ClientBinding {
                tls_stack: "ab0a1bf427ad_ecd0401ec68b",
                ..binding()
            },
        ] {
            assert_eq!(key().open(&token, &other), None, "{other:?}");
        }
    }

    #[test]
    fn a_token_from_another_server_key_does_not_open() {
        let other = key_from(&"x".repeat(32));

        assert_eq!(other.open(&token(), &binding()), None);
    }

    #[test]
    fn changing_any_byte_of_a_token_breaks_it() {
        let raw = URL_SAFE_NO_PAD.decode(token()).expect("base64");

        for index in 0..raw.len() {
            let mut tampered = raw.clone();
            tampered[index] ^= 1;

            let tampered = URL_SAFE_NO_PAD.encode(tampered);
            assert_eq!(key().open(&tampered, &binding()), None, "byte {index}");
        }
    }

    #[test]
    fn malformed_tokens_are_refused() {
        let token = token();

        for broken in [
            String::new(),
            "AAAA".to_string(),
            "not base64!".to_string(),
            token[..token.len() - 4].to_string(),
            format!("{token}AAAA"),
            "A".repeat(MAX_TOKEN_CHARS + 1),
        ] {
            assert_eq!(key().open(&broken, &binding()), None, "{broken:?}");
        }
    }

    #[test]
    fn decoding_refuses_a_payload_that_does_not_fit_its_kind() {
        for (tag, answer) in [
            (0, &[][..]),
            (6, &[][..]),
            (1, &[0][..]),
            (2, &[][..]),
            (3, &[1, 2, 3][..]),
            (4, &[1, 2, 3, 4][..]),
            (5, &[0][..]),
        ] {
            assert_eq!(Answer::decode(tag, answer), None, "tag {tag}");
        }
    }

    fn challenge(active_type: ChallengeType) -> DomainConfig {
        let mut domain: DomainConfig = serde_json::from_value(serde_json::json!({
            "domain": "example.com",
            "mode": { "type": "proxy", "backend_url": "http://127.0.0.1:1" }
        }))
        .expect("domain config");
        domain.challenge.active_type = active_type;
        domain.challenge.min_solve_time_ms = 400;
        domain
    }

    #[test]
    fn a_submission_is_accepted_from_the_minimum_time_until_expiry() {
        let session = session(Answer::Number(1));
        let math = challenge(ChallengeType::Math);

        assert!(!session.accepts_submission(&math, math.offered_challenges(), NOW_MS));
        assert!(!session.accepts_submission(&math, math.offered_challenges(), NOW_MS + 399));
        assert!(session.accepts_submission(&math, math.offered_challenges(), NOW_MS + 400));
        assert!(session.accepts_submission(&math, math.offered_challenges(), NOW_MS + 59_999));
        assert!(!session.accepts_submission(&math, math.offered_challenges(), NOW_MS + 60_000));
    }

    #[test]
    fn a_clock_that_moved_backwards_counts_as_too_fast() {
        let math = challenge(ChallengeType::Math);

        assert!(!session(Answer::Number(1)).accepts_submission(
            &math,
            math.offered_challenges(),
            NOW_MS - 1_000
        ));
    }

    #[test]
    fn a_token_for_one_challenge_cannot_answer_another() {
        let basic = session(Answer::Click);

        for active_type in [
            ChallengeType::JsPow,
            ChallengeType::Math,
            ChallengeType::Color,
            ChallengeType::Balloons,
            ChallengeType::Turnstile,
        ] {
            let domain = challenge(active_type);
            assert!(!basic.accepts_submission(&domain, domain.offered_challenges(), NOW_MS + 500));
        }
        let domain = challenge(ChallengeType::TotalBasic);
        assert!(basic.accepts_submission(&domain, domain.offered_challenges(), NOW_MS + 500));
    }

    #[test]
    fn a_type_that_only_a_rule_demands_is_answerable_too() {
        let mut domain = challenge(ChallengeType::JsPow);
        domain.waf.path_filter.custom_rules = vec![crate::config::CustomPathRule {
            id: "login".to_string(),
            match_type: crate::config::PathMatchType::Exact,
            pattern: "/login".to_string(),
            allowed_sources: Vec::new(),
            action: crate::config::RuleAction::challenge(ChallengeType::Balloons),
        }];
        let balloons = session(Answer::Balloons { seed: 1, count: 3 });

        assert!(balloons.accepts_submission(&domain, domain.offered_challenges(), NOW_MS + 500));
        assert!(!session(Answer::Click).accepts_submission(
            &domain,
            domain.offered_challenges(),
            NOW_MS + 500
        ));
    }
}
