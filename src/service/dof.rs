use once_cell::sync::OnceCell;

pub struct DofService {}

impl DofService {
    pub fn new() -> Self {
        Self {}
    }
}

pub fn get_dof_service() -> &'static DofService {
    static INSTANCE: OnceCell<DofService> = OnceCell::new();
    INSTANCE.get_or_init(|| DofService::new())
}
