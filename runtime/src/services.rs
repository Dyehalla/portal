use std::any::Any;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use portal_net::model::ServicePorts;

/// Register a supervisor to include its TCP port in announcements once it is ready.
pub(crate) trait NetworkService: Any + Send {
    fn id(&self) -> &'static str;
    fn port(&self) -> u16;
    fn ready(&self) -> bool;
    fn reconcile(&mut self, addresses: &[IpAddr]) -> Result<(), String>;
    fn stop(&mut self) -> Result<(), String>;
}

#[derive(Default)]
pub(crate) struct Services(Vec<Service>);

struct Service {
    supervisor: Box<dyn NetworkService>,
    retry_at: Option<Instant>,
    last_error: Option<String>,
}

impl Services {
    pub(crate) fn register(&mut self, supervisor: impl NetworkService) {
        self.0.push(Service {
            supervisor: Box::new(supervisor),
            retry_at: None,
            last_error: None,
        });
    }

    pub(crate) fn get<T: NetworkService>(&self) -> Option<&T> {
        self.0.iter().find_map(|service| {
            let supervisor: &dyn Any = service.supervisor.as_ref();
            supervisor.downcast_ref()
        })
    }

    pub(crate) fn running(&self) -> ServicePorts {
        self.0
            .iter()
            .map(|service| service.supervisor.as_ref())
            .filter(|supervisor| supervisor.ready())
            .map(|supervisor| (supervisor.id().to_owned(), supervisor.port()))
            .collect()
    }

    pub(crate) fn reconcile(&mut self, addresses: &[IpAddr]) {
        let now = Instant::now();
        for service in &mut self.0 {
            if service.retry_at.is_some_and(|at| at > now) {
                continue;
            }
            match service.supervisor.reconcile(addresses) {
                Ok(()) => {
                    service.retry_at = None;
                    service.last_error = None;
                }
                Err(error) => {
                    if service.last_error.as_ref() != Some(&error) {
                        eprintln!("portal: {}: {error}", service.supervisor.id());
                    }
                    service.last_error = Some(error);
                    service.retry_at = Some(now + Duration::from_secs(2));
                }
            }
        }
    }

    pub(crate) fn stop(&mut self) -> Vec<String> {
        self.0
            .iter_mut()
            .filter_map(|service| service.supervisor.stop().err())
            .collect()
    }
}
