use schemars::JsonSchema;
use serde::Deserialize;

/// Framework hardening a site can add, whatever its type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Preset {
    /// Laravel: method override, Telescope, Horizon, Ignition.
    Laravel,
    /// Ruby on Rails: method override, `/rails/info`.
    Rails,
    /// Symfony: method override, profiler and web debug toolbar.
    Symfony,
    /// Django: debug toolbar.
    Django,
    /// Express (Node.js): method override.
    Express,
    /// Spring Boot: actuator endpoints.
    Spring,
    /// ASP.NET: ELMAH and trace handlers.
    Aspnet,
    /// `FastAPI`: interactive docs and the generated spec.
    Fastapi,
    /// Generic PHP: `.php` files not declared explicitly, `phpinfo`, backup files.
    Php,
}

impl Preset {
    /// The name as written in configuration.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Laravel => "laravel",
            Self::Rails => "rails",
            Self::Symfony => "symfony",
            Self::Django => "django",
            Self::Express => "express",
            Self::Spring => "spring",
            Self::Aspnet => "aspnet",
            Self::Fastapi => "fastapi",
            Self::Php => "php",
        }
    }
}
