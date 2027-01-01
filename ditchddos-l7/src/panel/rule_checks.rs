//! Saved rule tests, and what a change would do to recent traffic.

use super::Panel;
use super::api::find_domain_index;
use super::tokens::TokenGrant;
use crate::config::{
    ApiAccess, ApiArea, DitchConfig, DomainConfig, RuleTestCase, TrafficSampleConfig,
};
use crate::replay::{ReplayReport, ReplayRequest};
use crate::rule_test::{CaseResult, run_cases};
use crate::server::admin::Refusal;
use serde::Serialize;
use serde_json::json;
use std::sync::Arc;
use tokio::sync::Semaphore;

/// A hundred tests keep a core busy, and whoever may read a domain may ask for them. Two, as a
/// change runs them before and after.
static RUNNING: Semaphore = Semaphore::const_new(2);

#[derive(Debug, Serialize)]
pub(super) struct CheckedCase {
    #[serde(flatten)]
    pub(super) result: CaseResult,
    /// It holds now and would not after the change.
    pub(super) broken: bool,
}

#[derive(Debug, Serialize)]
pub(super) struct DomainTests {
    domain: String,
    tests: Vec<RuleTestCase>,
    results: Vec<CaseResult>,
}

impl Panel {
    async fn run_rule_tests(
        &self,
        config: Arc<DitchConfig>,
        index: usize,
        cases: Vec<RuleTestCase>,
    ) -> Result<Vec<CaseResult>, Refusal> {
        let ip_sets = self.context.ip_sets.clone();
        let _running = RUNNING.acquire().await.map_err(Refusal::internal)?;
        let runtime = tokio::runtime::Handle::current();
        tokio::task::spawn_blocking(move || {
            runtime.block_on(run_cases(&config, index, &cases, ip_sets))
        })
        .await
        .map_err(Refusal::internal)
    }

    /// Runs the tests of the `proposed` domain before and after the change.
    pub(super) async fn compare_rule_tests(
        &self,
        before: Arc<DitchConfig>,
        after: Arc<DitchConfig>,
        name: &str,
        proposed: &DomainConfig,
    ) -> Result<Vec<CheckedCase>, Refusal> {
        if proposed.rule_tests.is_empty() {
            return Ok(Vec::new());
        }
        let cases = &proposed.rule_tests;
        let index = find_domain_index(&before, name)?;
        let (was, is) = tokio::join!(
            self.run_rule_tests(before, index, cases.clone()),
            self.run_rule_tests(after, index, cases.clone())
        );
        Ok(was?
            .into_iter()
            .zip(is?)
            .map(|(was, is)| CheckedCase {
                broken: was.holds && !is.holds,
                result: is,
            })
            .collect())
    }

    /// The replay of every node, added up, and the nodes that could not answer.
    pub(super) async fn replay(
        &self,
        config: Arc<DitchConfig>,
        name: &str,
        proposed: DomainConfig,
        grant: Option<&TokenGrant>,
    ) -> Result<(ReplayReport, Vec<serde_json::Value>), Refusal> {
        let current = config.domains[find_domain_index(&config, name)?]
            .domain
            .clone();
        let mut whole = ReplayReport::default();
        let mut failed = Vec::new();
        let request = ReplayRequest { current, proposed };
        let local = async {
            self.context.local.as_ref()?;
            Some(
                crate::replay::run_off_reactor(
                    &self.context.engine,
                    &self.context.under_attack,
                    self.context.ip_sets.clone(),
                    request.current.clone(),
                    request.proposed.clone(),
                )
                .await,
            )
        };
        let (local, workers) = tokio::join!(local, self.context.manager.replay(&request));
        let answers = local
            .map(|result| (config.node_id.clone(), result))
            .into_iter()
            .chain(workers.into_iter().map(|reply| (reply.url, reply.result)));
        for (node, result) in answers {
            match result {
                Ok(report) => whole.merge(report),
                Err(error) => failed.push(json!({ "node": node, "error": error })),
            }
        }
        // Addresses and paths of visitors are part of the statistics, not of the settings.
        if grant.is_some_and(|grant| !grant.token.allows(ApiArea::Stats, ApiAccess::Read)) {
            for shift in &mut whole.shifts {
                shift.examples.clear();
            }
        }
        Ok((whole, failed))
    }

    pub(super) async fn all_rule_tests(
        &self,
        grant: Option<&TokenGrant>,
    ) -> Result<Vec<DomainTests>, Refusal> {
        let config = self.context.engine.snapshot();
        let mut all = Vec::new();
        for (index, domain) in config.domains.iter().enumerate() {
            if domain.rule_tests.is_empty()
                || grant.is_some_and(|grant| !grant.covers(&domain.domain))
            {
                continue;
            }
            let tests = domain.rule_tests.clone();
            all.push(DomainTests {
                domain: domain.domain.clone(),
                results: self
                    .run_rule_tests(Arc::clone(&config), index, tests.clone())
                    .await?,
                tests,
            });
        }
        Ok(all)
    }

    pub(super) async fn put_rule_tests(
        &self,
        name: &str,
        tests: Vec<RuleTestCase>,
        grant: Option<&TokenGrant>,
    ) -> Result<Vec<DomainTests>, Refusal> {
        self.edit_config(|config| {
            let index = find_domain_index(config, name)?;
            config.domains[index].rule_tests = tests;
            Ok(())
        })
        .await?;
        self.all_rule_tests(grant).await
    }

    pub(super) fn traffic_sample(&self) -> serde_json::Value {
        json!({
            "settings": self.context.engine.load().traffic_sample,
            // Workers keep their own.
            "held": self.context.local.is_some().then(crate::replay::held),
        })
    }

    pub(super) async fn put_traffic_sample(
        &self,
        settings: TrafficSampleConfig,
    ) -> Result<serde_json::Value, Refusal> {
        self.edit_config(|config| {
            config.traffic_sample = settings;
            Ok(())
        })
        .await?;
        Ok(self.traffic_sample())
    }
}
