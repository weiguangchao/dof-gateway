// Service traits and types are exported from this module
// Use Rocket State for dependency injection instead of global statics

// Re-export all traits
pub use crate::service::traits::{
    ConfigServiceTrait, DofServiceTrait, LoginServiceTrait, MysqlServiceTrait,
};

// Re-export all service implementations
pub use crate::service::config::ConfigService;
pub use crate::service::dof::DofService;
pub use crate::service::login::LoginService;
pub use crate::service::mysql::MysqlService;
