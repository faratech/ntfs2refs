//! Positional wire rows for the paged inventory. The existing typed reader
//! accepts both these rows and the historical named JSON. Standalone inventory
//! exports keep their named fields.
use super::super::{
    AttributeInventory, Extent, FileInventory, NameInventory, StandardInformation, StreamInventory,
};
use serde::{Serialize, Serializer};

pub(super) struct FileRow<'a>(pub &'a FileInventory);

impl Serialize for FileRow<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let file = self.0;
        (
            file.record_number,
            file.sequence_number,
            file.hard_link_count,
            file.is_directory,
            file.is_metadata,
            file.metadata_role,
            file.metadata_role_issue,
            file.base_file_reference,
            Rows(file.names.iter().map(NameRow)),
            file.standard_information.as_ref().map(StandardRow),
            Rows(file.streams.iter().map(StreamRow)),
            Rows(file.attributes.iter().map(AttributeRow)),
            &file.extended_attributes,
            &file.reparse,
        )
            .serialize(serializer)
    }
}

// Serialize a borrowed sequence without collecting a second vector of fields.
struct Rows<I>(I);
impl<I: Clone + Iterator<Item: Serialize>> Serialize for Rows<I> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.0.clone())
    }
}

struct NameRow<'a>(&'a NameInventory);
impl Serialize for NameRow<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let name = self.0;
        (
            &name.name,
            &name.name_utf16,
            name.namespace,
            name.parent_record_number,
            name.parent_sequence_number,
        )
            .serialize(serializer)
    }
}

struct StandardRow<'a>(&'a StandardInformation);
impl Serialize for StandardRow<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let info = self.0;
        (
            info.creation_time,
            info.modification_time,
            info.mft_change_time,
            info.access_time,
            info.file_attributes,
            info.security_id,
        )
            .serialize(serializer)
    }
}

struct ExtentRow<'a>(&'a Extent);
impl Serialize for ExtentRow<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let extent = self.0;
        (extent.logical_offset, extent.physical_offset, extent.length).serialize(serializer)
    }
}

struct StreamRow<'a>(&'a StreamInventory);
impl Serialize for StreamRow<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let stream = self.0;
        (
            &stream.name,
            &stream.name_utf16,
            stream.resident,
            stream.flags,
            stream.logical_size,
            stream.initialized_size,
            stream.allocated_size,
            Rows(stream.extents.iter().map(ExtentRow)),
            &stream.resident_sha256,
            &stream.logical_sha256,
            stream.logical_hash_status,
        )
            .serialize(serializer)
    }
}

struct AttributeRow<'a>(&'a AttributeInventory);
impl Serialize for AttributeRow<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let attribute = self.0;
        (
            attribute.type_code,
            attribute.instance,
            &attribute.name_utf16,
            attribute.flags,
            attribute.resident,
            attribute.logical_size,
            attribute.initialized_size,
            attribute.allocated_size,
            attribute.lowest_vcn,
            attribute.compression_unit,
            attribute.total_allocated_size,
            Rows(attribute.extents.iter().map(ExtentRow)),
            &attribute.resident_sha256,
            &attribute.resident_metadata_hex,
        )
            .serialize(serializer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn positional_rows_round_trip_all_nested_inventory_fields() {
        let named = json!({
            "record_number": 42,
            "sequence_number": 3,
            "hard_link_count": 2,
            "is_directory": false,
            "is_metadata": true,
            "metadata_role": "unresolved",
            "metadata_role_issue": "missing_parent",
            "base_file_reference": 987,
            "names": [{
                "name": "x",
                "name_utf16": [120],
                "namespace": 3,
                "parent_record_number": 51,
                "parent_sequence_number": 7
            }],
            "standard_information": {
                "creation_time": 10,
                "modification_time": 20,
                "mft_change_time": 30,
                "access_time": 40,
                "file_attributes": 32,
                "security_id": 87
            },
            "streams": [{
                "name": "s",
                "name_utf16": [115],
                "resident": false,
                "flags": 4,
                "logical_size": 5000,
                "initialized_size": 4000,
                "allocated_size": 8192,
                "extents": [{"logical_offset": 0, "physical_offset": 8192, "length": 4096},
                            {"logical_offset": 4096, "physical_offset": null, "length": 4096}],
                "resident_sha256": "abc",
                "logical_sha256": "0123",
                "logical_hash_status": "complete"
            }],
            "attributes": [{
                "type_code": 128,
                "instance": 2,
                "name_utf16": [115],
                "flags": 8,
                "resident": false,
                "logical_size": 5000,
                "initialized_size": 4000,
                "allocated_size": 8192,
                "lowest_vcn": 1,
                "compression_unit": 4,
                "total_allocated_size": 4096,
                "extents": [{"logical_offset": 4096, "physical_offset": 16384, "length": 4096}],
                "resident_sha256": "abcd",
                "resident_metadata_hex": "0012"
            }]
        });
        let file: FileInventory = serde_json::from_value(named.clone()).unwrap();
        let encoded = serde_json::to_vec(&FileRow(&file)).unwrap();
        let decoded: FileInventory = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(serde_json::to_value(&decoded).unwrap(), named);
        assert!(encoded.len() < serde_json::to_vec(&file).unwrap().len() / 2);
    }
}
