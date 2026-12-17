/// A new request id. A version 7 UUID is time ordered, which keeps log lines sortable by id.
pub(crate) fn new_request_id() -> String {
    uuid::Uuid::now_v7().to_string()
}
