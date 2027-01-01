//! Генератор стратегий для профиля TLS.
//!
//! Вместо фиксированного списка стратегия собирается из частей, как это
//! делает blockcheck2 из zapret2, но поэтапно:
//!
//! * **Разведка** — небольшой набор кандидатов разных семейств: чистая резка,
//!   fake с каждым способом «испортить» поддельный пакет (fooling), hostfakesplit,
//!   seqovl. По результату видно, какие fooling проходят у этого провайдера:
//!   поддельный пакет должен дойти до ТСПУ, но быть отброшен сервером.
//! * **Проверенные** — готовые стратегии из сборки Flowseal для этой группы.
//! * **Расширение** — для двух лучших fooling перебираются способы резки и
//!   позиции, fake с именем google, двойной fake, fakedsplit, hostfakesplit.
//! * **Запас** — стратегии из каталога (его можно обновлять с сервера),
//!   которые ещё не проверялись.
//!
//! Все аргументы — функции из zapret-antidpi.lua движка, проверенного коммита.

use crate::catalog::{Catalog, Strategy};
use crate::lists::Group;

/// Способы сделать поддельный пакет «невидимым» для сервера.
/// (id для имени стратегии, аргументы lua-desync)
pub const FOOLINGS: &[(&str, &str, &str)] = &[
    ("md5", "tcp_md5", "md5"),
    ("seq", "tcp_seq=-10000:tcp_ack=-66000", "badseq"),
    ("ts", "tcp_ts=-600000", "timestamp"),
    ("badsum", "badsum", "badsum"),
    ("ttl", "ip_autottl=-2,3-20", "autottl"),
];

const FAKE: &str = "fake:blob=fake_default_tls";
const GOOGLE: &str = "tls_mod=rnd,dupsid,sni=www.google.com";

fn s(id: &str, name: &str, desync: &[String]) -> Strategy {
    Strategy::new(id, name, &[], desync)
}

fn fake(fool: &str, google: bool, repeats: u32) -> String {
    if google {
        format!("{FAKE}:{fool}:repeats={repeats}:{GOOGLE}")
    } else {
        format!("{FAKE}:{fool}:repeats={repeats}")
    }
}

/// Этап 1: разведка.
pub fn seeds() -> Vec<Strategy> {
    let mut v = vec![
        s("hfs-google-md5", "hostfakesplit (имя google), md5", &["hostfakesplit:host=www.google.com:tcp_md5:repeats=4".into()]),
        s("fakeg-md5-mdis", "fake google md5 + multidisorder 1,midsld", &[fake("tcp_md5", true, 6), "multidisorder:pos=1,midsld".into()]),
        s("seqovl-google", "multisplit 1 + seqovl с ClientHello google", &["multisplit:pos=1:seqovl=681:seqovl_pattern=tls_google".into()]),
        s("split-1-midsld", "multisplit 1,midsld", &["multisplit:pos=1,midsld".into()]),
        s("dis-1-midsld", "multidisorder 1,midsld", &["multidisorder:pos=1,midsld".into()]),
        s("split-sniext", "multisplit sniext+1", &["multisplit:pos=sniext+1".into()]),
        s("dis-midsld", "multidisorder midsld", &["multidisorder:pos=midsld".into()]),
    ];
    for (id, fool, title) in FOOLINGS {
        v.push(s(
            &format!("fake-{id}-mdis"),
            &format!("fake {title} + multidisorder 1,midsld"),
            &[fake(fool, false, 6), "multidisorder:pos=1,midsld".into()],
        ));
    }
    v
}

/// Какой fooling использует стратегия (по id из генератора).
pub fn fooling_of(strategy_id: &str) -> Option<&'static str> {
    FOOLINGS.iter().find(|(id, ..)| strategy_id.split('-').any(|p| p == *id)).map(|(id, ..)| *id)
}

/// Этап 2: варианты для выбранных fooling (лучшие первыми).
pub fn expand(foolings: &[&str]) -> Vec<Strategy> {
    let mut v = Vec::new();
    for fid in foolings {
        let Some((id, fool, title)) = FOOLINGS.iter().find(|(i, ..)| i == fid) else { continue };
        let n = |what: &str| format!("{what}, {title}");
        v.extend([
            s(&format!("fakeg-{id}-mdis"), &n("fake google + multidisorder 1,midsld"), &[fake(fool, true, 6), "multidisorder:pos=1,midsld".into()]),
            s(&format!("fakeg-{id}-split"), &n("fake google + multisplit 1,midsld"), &[fake(fool, true, 6), "multisplit:pos=1,midsld".into()]),
            s(&format!("fakeg11-{id}-dismid"), &n("fake google x11 + multidisorder midsld"), &[fake(fool, true, 11), "multidisorder:pos=midsld".into()]),
            s(&format!("fake-{id}-sniext"), &n("fake + multisplit sniext+1"), &[fake(fool, false, 6), "multisplit:pos=sniext+1".into()]),
            s(&format!("fake2-{id}-mdis"), &n("двойной fake + multidisorder 1,midsld"), &[
                format!("fake:blob=0x00000000:{fool}:repeats=6"), fake(fool, true, 6), "multidisorder:pos=1,midsld".into(),
            ]),
            s(&format!("fds-{id}-midsld"), &n("fakedsplit midsld"), &[format!("fakedsplit:pos=midsld:{fool}")]),
            s(&format!("fdd-{id}-midsld"), &n("fakeddisorder midsld"), &[format!("fakeddisorder:pos=midsld:{fool}")]),
            s(&format!("fds-{id}-1midsld"), &n("fakedsplit 1,midsld"), &[format!("fakedsplit:pos=1,midsld:{fool}")]),
            s(&format!("hfs-{id}"), &n("hostfakesplit"), &[format!("hostfakesplit:{fool}:repeats=4")]),
            s(&format!("hfs-google-{id}"), &n("hostfakesplit (имя google)"), &[format!("hostfakesplit:host=www.google.com:{fool}:repeats=4")]),
            s(&format!("hfsd-google-{id}"), &n("hostfakesplit (имя google) с disorder"), &[format!("hostfakesplit:host=www.google.com:disorder_after:{fool}:repeats=4")]),
        ]);
    }
    v.extend([
        s("seqovl-1-10midsld", "multisplit 10,midsld + seqovl 1", &["multisplit:pos=10,midsld:seqovl=1".into()]),
        s("seqovl-google-2", "multisplit 2 + seqovl с ClientHello google", &["multisplit:pos=2:seqovl=681:seqovl_pattern=tls_google".into()]),
        s("split-2", "multisplit 2", &["multisplit:pos=2".into()]),
        s("dis-many", "multidisorder по 7 точкам", &["multidisorder:pos=1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1".into()]),
    ]);
    v
}

/// Проверенные стратегии каталога для группы (пробуются между разведкой и расширением).
pub fn proven(catalog: &Catalog, group: Group) -> Vec<Strategy> {
    catalog.proven.iter().filter(|p| p.groups.contains(&group)).map(|p| p.strategy.clone()).collect()
}

/// Этап 3: стратегии каталога, которых ещё не было.
pub fn extras(catalog: &Catalog, tried_keys: &[String]) -> Vec<Strategy> {
    catalog
        .strategies
        .iter()
        .filter(|s| !tried_keys.contains(&s.key()))
        .map(|s| Strategy { id: format!("cat-{}", s.id), ..s.clone() })
        .collect()
}

/// Выбрать до двух fooling, которые показали себя лучше всего.
/// scores — (id стратегии, набранные баллы).
pub fn rank_foolings(scores: &[(String, u32)]) -> Vec<&'static str> {
    let mut best: Vec<(&'static str, u32)> = FOOLINGS.iter().map(|(id, ..)| (*id, 0)).collect();
    for (sid, sc) in scores {
        if let Some(f) = fooling_of(sid) {
            if let Some(e) = best.iter_mut().find(|(id, _)| *id == f) {
                e.1 = e.1.max(*sc);
            }
        }
    }
    best.sort_by(|a, b| b.1.cmp(&a.1)); // сортировка устойчивая: при равенстве — порядок FOOLINGS
    let positive: Vec<&'static str> = best.iter().filter(|(_, s)| *s > 0).map(|(id, _)| *id).take(2).collect();
    if positive.is_empty() {
        // Ничего не прошло: пробуем два самых частых рабочих варианта.
        vec!["md5", "ttl"]
    } else {
        positive
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_strategies_are_valid_and_unique() {
        let mut all = seeds();
        all.extend(expand(&["md5", "seq", "ts", "badsum", "ttl"]));
        // Разведка и расширение могут выдать одну и ту же стратегию (поиск
        // отбрасывает её по ключу), но один id не должен означать разные стратегии.
        let mut ids = std::collections::HashMap::new();
        for s in &all {
            s.validate().unwrap();
            if let Some(k) = ids.insert(s.id.clone(), s.key()) {
                assert_eq!(k, s.key(), "id {} у разных стратегий", s.id);
            }
        }
    }

    #[test]
    fn foolings_ranked() {
        assert_eq!(fooling_of("fakeg-md5-mdis"), Some("md5"));
        assert_eq!(fooling_of("hfs-google-ttl"), Some("ttl"));
        assert_eq!(fooling_of("split-1-midsld"), None);
        let r = rank_foolings(&[("fake-ts-mdis".into(), 5), ("fake-md5-mdis".into(), 3), ("fake-badsum-mdis".into(), 0)]);
        assert_eq!(r, vec!["ts", "md5"]);
        assert_eq!(rank_foolings(&[]), vec!["md5", "ttl"]);
    }

    #[test]
    fn extras_skip_tried() {
        let c = Catalog::embedded();
        let all = extras(&c, &[]);
        assert_eq!(all.len(), c.strategies.len());
        let fewer = extras(&c, &[c.strategies[0].key()]);
        assert_eq!(fewer.len(), c.strategies.len() - 1);
        assert!(fewer.iter().all(|s| s.id.starts_with("cat-")));
    }
}
