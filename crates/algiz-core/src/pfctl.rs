//! `pfctl -v -s rules` output parsing (shape ported from AegirCore's
//! `PFRules.parseRuleStats`). Pure function, unit-tested.
//!
//! The rule counters are the runtime proof a sandbox holds: blocked packet
//! counts on the block rule climbing while a sandboxed process runs.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleStat {
    pub rule: String,
    pub evaluations: u64,
    pub packets: u64,
    pub bytes: u64,
}

const ACTION_KEYWORDS: [&str; 8] = [
    "pass", "block", "match", "anchor", "scrub", "nat", "rdr", "antispoof",
];

/// Parse the output of `pfctl -a <anchor> -v -s rules` into per-rule
/// counters. Counter lines (`[Evaluations: N ...]`) attach to the most
/// recent rule line; anything that is not a rule or counter line is noise
/// (ALTQ warnings etc.) and ignored.
pub fn parse_rule_stats(pfctl_output: &str) -> Vec<RuleStat> {
    let mut result: Vec<RuleStat> = Vec::new();
    let mut current_rule: Option<String> = None;
    let mut evals: u64 = 0;
    let mut packets: u64 = 0;
    let mut bytes: u64 = 0;

    macro_rules! flush {
        () => {
            if let Some(rule) = current_rule.take() {
                result.push(RuleStat {
                    rule,
                    evaluations: evals,
                    packets,
                    bytes,
                });
            }
            evals = 0;
            packets = 0;
            bytes = 0;
        };
    }

    for raw_line in pfctl_output.split('\n') {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            if current_rule.is_some() {
                evals += extract_int(line, "Evaluations:");
                packets += extract_int(line, "Packets:");
                bytes += extract_int(line, "Bytes:");
            }
            continue;
        }
        // Strip an OpenBSD-style "@N " rule-number prefix if present.
        let rule_line = if line.starts_with('@') {
            match line.find(' ') {
                Some(space) => &line[space + 1..],
                None => line,
            }
        } else {
            line
        };
        let first_word = rule_line.split(' ').next().unwrap_or("");
        if ACTION_KEYWORDS.contains(&first_word) {
            flush!();
            current_rule = Some(rule_line.to_string());
        }
        // Anything else is noise — ignore.
    }
    // Final flush (no counter reset needed — nothing reads them after).
    if let Some(rule) = current_rule.take() {
        result.push(RuleStat {
            rule,
            evaluations: evals,
            packets,
            bytes,
        });
    }
    result
}

fn extract_int(line: &str, key: &str) -> u64 {
    let Some(range) = line.find(key) else {
        return 0;
    };
    let rest = line[range + key.len()..].trim_start();
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse().unwrap_or(0)
}

/// Replace the numeric uid in a displayed `user = 123` qualifier with `*`,
/// so pf's per-uid expansions of one source rule group together.
fn normalize_rule_text(rule: &str) -> String {
    let Some(pos) = rule.find("user = ") else {
        return rule.to_string();
    };
    let digits_start = pos + "user = ".len();
    let rest = &rule[digits_start..];
    let digits_len = rest.chars().take_while(|c| c.is_ascii_digit()).count();
    if digits_len == 0 {
        return rule.to_string();
    }
    format!("{}*{}", &rule[..digits_start], &rest[digits_len..])
}

/// Collapse pf's per-uid rule expansions for human display.
///
/// When pf loads `pass out proto tcp all user { 0, 65, 501, ... }` it
/// expands the list into one rule per uid (`... user = 501 flags S/SA keep
/// state`); printing them all buries the signal under hundreds of lines.
/// Rules whose text is identical after uid normalization are merged into
/// one entry with summed counters, rendered as `user = <N uids>`. Rules
/// without a uid qualifier pass through unchanged, and group order follows
/// first appearance (pf displays expansions consecutively anyway).
///
/// Presentation only — the wire format keeps full per-rule fidelity.
pub fn collapse_rule_stats(rules: &[RuleStat]) -> Vec<RuleStat> {
    let mut order: Vec<String> = Vec::new();
    let mut groups: std::collections::HashMap<String, (usize, RuleStat)> =
        std::collections::HashMap::new();
    for r in rules {
        let key = normalize_rule_text(&r.rule);
        match groups.get_mut(&key) {
            Some((count, agg)) => {
                *count += 1;
                agg.evaluations += r.evaluations;
                agg.packets += r.packets;
                agg.bytes += r.bytes;
            }
            None => {
                order.push(key.clone());
                groups.insert(key, (1, r.clone()));
            }
        }
    }
    order
        .into_iter()
        .map(|key| {
            let (count, mut agg) = groups.remove(&key).expect("group exists");
            if count > 1 && key.contains("user = *") {
                agg.rule = key.replace("user = *", &format!("user = <{count} uids>"));
            }
            agg
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_rules_with_counters() {
        let output = "\
block drop out proto { tcp, udp, icmp, ipv6-icmp } all
  [ Evaluations: 1342        Packets: 77         Bytes: 4620       States: 0     ]
  [ Inserted: 4               ]
pass out on lo0 inet proto { tcp, udp, icmp } from 127.0.0.0/8 to 127.0.0.0/8
  [ Evaluations: 50          Packets: 50         Bytes: 3000       States: 0     ]
pass out proto { tcp, udp, icmp, ipv6-icmp } all user { 0, 65, 501 }
  [ Evaluations: 1200        Packets: 1100       Bytes: 999000     States: 12    ]
";
        let rules = parse_rule_stats(output);
        assert_eq!(rules.len(), 3);
        assert_eq!(rules[0].rule, "block drop out proto { tcp, udp, icmp, ipv6-icmp } all");
        assert_eq!(rules[0].evaluations, 1342);
        assert_eq!(rules[0].packets, 77);
        assert_eq!(rules[0].bytes, 4620);
        assert_eq!(rules[1].packets, 50);
        assert_eq!(rules[2].packets, 1100);
        assert_eq!(rules[2].bytes, 999000);
    }

    #[test]
    fn strips_rule_number_prefixes_and_ignores_noise() {
        let output = "\
ALTQ related functions are not available on this platform
@0 block drop out all
  [ Evaluations: 5             Packets: 3         Bytes: 180        States: 0     ]
some other noise line
@1 pass out on lo0 all
  [ Evaluations: 1             Packets: 1         Bytes: 60         States: 0     ]
";
        let rules = parse_rule_stats(output);
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].rule, "block drop out all");
        assert_eq!(rules[0].packets, 3);
        assert_eq!(rules[1].rule, "pass out on lo0 all");
    }

    #[test]
    fn counters_before_any_rule_are_ignored() {
        let output = "[ Evaluations: 99  Packets: 99  Bytes: 99 ]\npass out all\n";
        let rules = parse_rule_stats(output);
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].evaluations, 0);
    }

    #[test]
    fn empty_output_yields_no_rules() {
        assert!(parse_rule_stats("").is_empty());
        assert!(parse_rule_stats("\n\n  \n").is_empty());
    }

    fn stat(rule: &str, packets: u64) -> RuleStat {
        RuleStat {
            rule: rule.to_string(),
            evaluations: packets * 2,
            packets,
            bytes: packets * 64,
        }
    }

    #[test]
    fn per_uid_expansions_collapse_into_one_summary() {
        let rules = vec![
            stat("pass out proto tcp all user = 0 flags SA/SA keep state", 1),
            stat("pass out proto tcp all user = 65 flags SA/SA keep state", 2),
            stat("pass out proto tcp all user = 501 flags SA/SA keep state", 3),
        ];
        let collapsed = collapse_rule_stats(&rules);
        assert_eq!(collapsed.len(), 1);
        assert_eq!(
            collapsed[0].rule,
            "pass out proto tcp all user = <3 uids> flags SA/SA keep state"
        );
        assert_eq!(collapsed[0].packets, 6);
        assert_eq!(collapsed[0].evaluations, 12);
        assert_eq!(collapsed[0].bytes, 384);
    }

    #[test]
    fn non_user_rules_pass_through_and_order_is_preserved() {
        let rules = vec![
            stat("block drop out proto tcp all", 10),
            stat("pass out proto tcp all flags R/R no state", 0),
            stat("pass out on lo0 inet proto tcp from 127.0.0.0/8 to 127.0.0.0/8 flags S/SA keep state", 5),
            stat("pass out proto tcp all user = 501 flags S/SA keep state", 7),
            stat("pass out proto tcp all user = 502 flags S/SA keep state", 8),
            stat("pass out proto udp all user = 65 keep state", 26),
        ];
        let collapsed = collapse_rule_stats(&rules);
        assert_eq!(collapsed.len(), 5);
        assert_eq!(collapsed[0].rule, "block drop out proto tcp all");
        assert_eq!(collapsed[0].packets, 10);
        assert_eq!(collapsed[1].rule, "pass out proto tcp all flags R/R no state");
        assert!(collapsed[2].rule.contains("on lo0 inet proto tcp"));
        assert_eq!(collapsed[2].packets, 5);
        assert_eq!(
            collapsed[3].rule,
            "pass out proto tcp all user = <2 uids> flags S/SA keep state"
        );
        assert_eq!(collapsed[3].packets, 15);
        // A single-uid rule (e.g. one sandbox's egress pass) is NOT rewritten.
        assert_eq!(collapsed[4].rule, "pass out proto udp all user = 65 keep state");
        assert_eq!(collapsed[4].packets, 26);
    }

    #[test]
    fn single_egress_pass_is_not_collapsed() {
        let rules = vec![stat(
            "pass out proto tcp from any to api.example.com port 443 user = 499 flags S/SA keep state",
            4,
        )];
        let collapsed = collapse_rule_stats(&rules);
        assert_eq!(collapsed.len(), 1);
        assert!(collapsed[0].rule.contains("user = 499"));
        assert_eq!(collapsed[0].packets, 4);
    }

    #[test]
    fn empty_input_collapses_to_empty() {
        assert!(collapse_rule_stats(&[]).is_empty());
    }
}
