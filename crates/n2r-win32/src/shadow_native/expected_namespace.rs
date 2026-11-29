//! Exact expected child names, grouped by parent and stored without a heap
//! allocation or tree node for each name.
use super::{ExpectedNamespaceChild, NamespaceChild, invalid};
use std::{collections::BTreeMap, io, mem, ops::Range};

#[derive(Clone, Copy, Default)]
pub(super) struct NamespaceCapacity {
    entries: usize,
    name_units: usize,
}

impl NamespaceCapacity {
    pub(super) fn include(&mut self, name: &str) -> io::Result<()> {
        self.entries = self
            .entries
            .checked_add(1)
            .ok_or_else(|| invalid("expected namespace entry count overflow"))?;
        self.name_units = self
            .name_units
            .checked_add(name.encode_utf16().count())
            .ok_or_else(|| invalid("expected namespace name length overflow"))?;
        Ok(())
    }

    pub(super) fn allocation_bytes(self) -> io::Result<u64> {
        self.entries
            .checked_mul(mem::size_of::<Entry>())
            .and_then(|entries| entries.checked_add(self.name_units.checked_mul(2)?))
            .map(|bytes| bytes as u64)
            .ok_or_else(|| invalid("expected namespace storage size overflow"))
    }
}

struct Entry {
    parent: usize,
    name: Range<usize>,
    child: ExpectedNamespaceChild,
}

pub(super) struct ExpectedNamespace {
    parents: BTreeMap<Vec<String>, usize>,
    names: Vec<u16>,
    entries: Vec<Entry>,
}

impl ExpectedNamespace {
    pub(super) fn new(capacity: NamespaceCapacity) -> io::Result<Self> {
        let mut names = Vec::new();
        names
            .try_reserve_exact(capacity.name_units)
            .map_err(io::Error::other)?;
        let mut entries = Vec::new();
        entries
            .try_reserve_exact(capacity.entries)
            .map_err(io::Error::other)?;
        if names.capacity() != capacity.name_units || entries.capacity() != capacity.entries {
            return Err(invalid(
                "expected namespace storage differs from its reservation",
            ));
        }
        Ok(Self {
            parents: BTreeMap::new(),
            names,
            entries,
        })
    }

    pub(super) fn insert(
        &mut self,
        parent: &[String],
        name: &str,
        child: ExpectedNamespaceChild,
    ) -> io::Result<()> {
        let units = name.encode_utf16().count();
        if self.entries.len() == self.entries.capacity()
            || units > self.names.capacity() - self.names.len()
        {
            return Err(invalid(
                "expected namespace exceeds its reserved names or entries",
            ));
        }
        let parent = match self.parents.get(parent) {
            Some(&id) => id,
            None => {
                let id = self.parents.len();
                self.parents.insert(parent.to_vec(), id);
                id
            }
        };
        let start = self.names.len();
        self.names.extend(name.encode_utf16());
        self.entries.push(Entry {
            parent,
            name: start..self.names.len(),
            child,
        });
        Ok(())
    }

    pub(super) fn finish(&mut self) -> io::Result<()> {
        if self.entries.len() != self.entries.capacity()
            || self.names.len() != self.names.capacity()
        {
            return Err(invalid(
                "expected namespace does not cover its planned names and entries",
            ));
        }
        let names = &self.names;
        self.entries.sort_unstable_by(|left, right| {
            left.parent
                .cmp(&right.parent)
                .then_with(|| names[left.name.clone()].cmp(&names[right.name.clone()]))
        });
        for pair in self.entries.windows(2) {
            let [left, right] = pair else {
                unreachable!("two entries per window")
            };
            if left.parent == right.parent && names[left.name.clone()] == names[right.name.clone()]
            {
                let alias = [left, right]
                    .iter()
                    .any(|entry| matches!(entry.child.child(), NamespaceChild::Alias(_)));
                let reason = if alias {
                    "Windows alias collides with an expected namespace name"
                } else {
                    "duplicate expected namespace name"
                };
                let parent = self
                    .parents
                    .iter()
                    .find(|(_, id)| **id == left.parent)
                    .map_or(String::new(), |(path, _)| path.join("\\"));
                let name = String::from_utf16_lossy(&names[left.name.clone()]);
                return Err(invalid(&format!("{reason}: \\{parent}\\{name}")));
            }
        }
        Ok(())
    }

    pub(super) fn children(&mut self, parent: &[String]) -> ExpectedChildren<'_> {
        let span = self.parents.get(parent).map_or(0..0, |&parent| {
            self.entries.partition_point(|entry| entry.parent < parent)
                ..self.entries.partition_point(|entry| entry.parent <= parent)
        });
        ExpectedChildren {
            names: &self.names,
            entries: &mut self.entries[span],
        }
    }
}

pub(super) struct ExpectedChildren<'a> {
    names: &'a [u16],
    entries: &'a mut [Entry],
}

impl ExpectedChildren<'_> {
    pub(super) fn len(&self) -> usize {
        self.entries.len()
    }

    fn index_of(&self, name: &[u16]) -> Option<usize> {
        self.entries
            .binary_search_by(|entry| self.names[entry.name.clone()].cmp(name))
            .ok()
    }

    pub(super) fn contains_key(&self, name: &[u16]) -> bool {
        self.index_of(name).is_some()
    }

    pub(super) fn get_mut(&mut self, name: &[u16]) -> Option<&mut ExpectedNamespaceChild> {
        let index = self.index_of(name)?;
        Some(&mut self.entries[index].child)
    }
}
