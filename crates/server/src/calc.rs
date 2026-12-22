//! Calculation fields evaluated on the host: a field's stored formula,
//! decoded and run with BaseCraft's formula crates (`fmformula`, `cal01`)
//! against each record of its table. The host needs this for stored
//! calculations after `UPDATE_TABLE` (schema.md §4) and for finds on
//! unstored calculations (find.md §3).

use std::collections::BTreeMap;

use cal01::{Context, LocaleElements, Value};
use fmformula::{FieldRef, NameTable, Names};
use fmp12::schema::{DataType, DateOrder, FieldKind};

/// Each record's value of calculation field `field` of base table
/// `table`, as text in the file's locale (empty results included).
/// `None` when the field is not a calculation or its formula does not
/// decode.
pub fn values(file: &fmp12::File, table: u32, field: u32) -> Option<BTreeMap<u32, String>> {
    let tables = fmp12::schema::tables(file).ok()?;
    let tbl = tables.iter().find(|t| t.id == table)?;
    let def = tbl.fields.get(&field)?;
    if def.kind() != FieldKind::Calculated {
        return None;
    }
    let formula = fmformula::read_formula(file.bytes(), table, field).ok()??;
    let mut names = fmformula::script_calc::file_names(file.bytes()).ok()?;
    names.context = formula.context;
    let loc = locale(file);
    let calc = fmstore::scripts::Calc {
        source: formula.source,
        exec: formula.exec,
    };
    let expr = match fmformula::script_calc::decode_calc(&calc, loc, &names) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("  field {field}: formula not decoded ({e})");
            return None;
        }
    };
    let types: BTreeMap<u32, DataType> = tbl
        .fields
        .iter()
        .map(|(&id, f)| (id, f.data_type()))
        .collect();
    let records = fmp12::schema::records(file, tbl).ok()?;
    Some(
        records
            .into_iter()
            .map(|(id, values)| {
                let mut ctx = Record {
                    names: &names,
                    types: &types,
                    values: &values,
                    loc,
                };
                let text = cal01::eval(&expr, loc, &mut ctx).text(loc);
                (id, text)
            })
            .collect(),
    )
}

/// The file's formats as one of BaseCraft's locales.
// ponytail: month-first files read as en_US, others as fr_FR; map every
// file locale when a hosted file needs it.
pub fn locale(file: &fmp12::File) -> &'static LocaleElements {
    match fmp12::schema::locale(file).map(|l| l.date_order) {
        Ok(DateOrder::Mdy) | Err(_) => fmlocale::en_us(),
        _ => fmlocale::fr_fr(),
    }
}

/// One record as a calculation context: fields of the context occurrence
/// read from it, typed by their field type. Related occurrences, globals
/// and variables read as empty (a stored calculation cannot use them; an
/// unstored one that does is not served yet).
struct Record<'a> {
    names: &'a NameTable,
    types: &'a BTreeMap<u32, DataType>,
    values: &'a BTreeMap<u32, String>,
    loc: &'static LocaleElements,
}

impl Context for Record<'_> {
    fn field(&self, table: Option<&str>, name: &str) -> Result<Value, u32> {
        let Some(FieldRef { occurrence, field }) = self.names.field_id(table, name) else {
            let known = table.is_none_or(|t| {
                let t = t.to_lowercase();
                self.names
                    .occurrences
                    .iter()
                    .any(|o| o.1.to_lowercase() == t)
            });
            return Err(if known { 102 } else { 106 });
        };
        if occurrence != self.names.context() {
            return Ok(Value::empty());
        }
        let text = self.values.get(&field).cloned().unwrap_or_default();
        Ok(typed(text, self.types.get(&field).copied(), self.loc))
    }

    fn variable(&self, _name: &str, _rep: i64) -> Value {
        Value::empty()
    }

    fn set_variable(&mut self, _name: &str, _rep: i64, _value: Value) {}

    fn current_year(&self) -> i32 {
        current_year()
    }
}

pub fn current_year() -> i32 {
    let days = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() / 86_400);
    // Day 1 is 1 January of year 1; 1970-01-01 is day 719 163.
    cal15::cal::ymd(days as i64 + 719_163).0 as i32
}

/// Stored text as a value of the field's type.
fn typed(text: String, ty: Option<DataType>, loc: &'static LocaleElements) -> Value {
    if text.is_empty() {
        return Value::empty();
    }
    let ctx = cal15::Ctx {
        locale: loc,
        current_year: current_year(),
    };
    let temporal = match ty {
        Some(DataType::Number) => {
            let l = cal02::Locale {
                decimal: loc.decimal_sep,
                month_first: false,
            };
            return match cal02::text_to_number(&text, &l) {
                Ok(Some(n)) => Value::number(n),
                _ => Value::Text(text),
            };
        }
        Some(DataType::Date) => cal15::text::parse_date(&text, &ctx)
            .map(|(serial, _)| cal15::Value::Date { serial, sep: None }),
        Some(DataType::Time) => {
            cal15::text::parse_time(&text, &ctx).map(|(micros, _)| cal15::Value::Time {
                micros,
                twelve_hour: false,
                hour_only: false,
            })
        }
        Some(DataType::Timestamp) => {
            cal15::text::parse_timestamp(&text, &ctx).map(|us| cal15::Value::Timestamp(us, None))
        }
        _ => None,
    };
    temporal.map_or(Value::Text(text), Value::Temporal)
}

/// A test file: table Contacts with Name, Born (a date), Up = Upper ( Name )
/// (stored) and Len = Length ( Name ) (unstored), three records whose Up
/// is not computed yet.
#[cfg(test)]
pub(crate) mod sample {
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    use fmp12::schema::DataType;
    use fmp12::schema_edit::{Editor, FieldSpec, FieldType};

    pub struct Sample {
        pub path: PathBuf,
        pub table: u32,
        pub name: u32,
        pub born: u32,
        pub up: u32,
        pub len: u32,
    }

    fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
        r.unwrap_or_else(|e| panic!("{e:?}"))
    }

    pub fn build(tag: &str) -> Sample {
        let dir = std::env::temp_dir().join(format!("bcsrv-calc-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        ok(std::fs::create_dir_all(&dir));
        let file = ok(fmp12::File::from_bytes(ok(fmp12::schema_edit::new_file(
            "Contacts",
        ))));
        let mut ed = ok(Editor::open(&file));
        let table = ed
            .table_id("Contacts")
            .unwrap_or_else(|| panic!("no table"));
        let name = ok(ed.add_field(table, &FieldSpec::new("Name", DataType::Text)));
        let born = ok(ed.add_field(table, &FieldSpec::new("Born", DataType::Date)));
        let up = ok(ed.add_field(
            table,
            &FieldSpec::calculated("Up", DataType::Text, "Upper ( Name )"),
        ));
        let mut l = FieldSpec::calculated("Len", DataType::Number, "Length ( Name )");
        l.field_type = FieldType::Calculated {
            formula: "Length ( Name )".into(),
            stored: false,
            context: None,
            skip_empty: false,
        };
        let len = ok(ed.add_field(table, &l));
        let file = ok(ed.finish().and_then(fmp12::File::from_bytes));
        // A new BaseCraft file reads dates day first.
        let rows = [
            ("Ada", "10/12/1815"),
            ("Grace", "9/12/1906"),
            ("Alan", "23/6/1912"),
        ];
        let records: BTreeMap<u32, BTreeMap<u32, String>> = rows
            .iter()
            .enumerate()
            .map(|(i, (who, d))| {
                let v = [(name, *who), (born, *d)];
                (
                    i as u32 + 1,
                    v.iter().map(|(f, s)| (*f, s.to_string())).collect(),
                )
            })
            .collect();
        let bytes = ok(fmp12::save::save_records(
            &file,
            &BTreeMap::from([(table, records)]),
        ));
        let path = dir.join("Test.fmp12");
        ok(std::fs::write(&path, bytes));
        Sample {
            path,
            table,
            name,
            born,
            up,
            len,
        }
    }

    impl Drop for Sample {
        fn drop(&mut self) {
            if let Some(d) = self.path.parent() {
                let _ = std::fs::remove_dir_all(d);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formulas_evaluate_per_record() {
        let s = sample::build("eval");
        let file = fmp12::File::open(&s.path).unwrap_or_else(|e| panic!("{e}"));
        let up = values(&file, s.table, s.up).unwrap_or_default();
        assert_eq!(up.values().collect::<Vec<_>>(), ["ADA", "GRACE", "ALAN"]);
        let len = values(&file, s.table, s.len).unwrap_or_default();
        assert_eq!(len.values().collect::<Vec<_>>(), ["3", "5", "4"]);
        // Not calculations.
        assert_eq!(values(&file, s.table, s.name), None);
        assert_eq!(values(&file, s.table, s.born), None);
    }
}
