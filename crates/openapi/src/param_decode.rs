use serde_json::{Map, Value as Json};

use crate::{Parameter, Shape, Style};

/// Turns a path or header parameter's text into a JSON value, following its `style` and
/// `explode`. Returns `None` if the text does not have the style's form.
pub(crate) fn decode_text(parameter: &Parameter, shape: &Shape, text: &str) -> Option<Json> {
    if parameter.json {
        return serde_json::from_str(text).ok();
    }
    let (body, separator) = match parameter.style {
        Style::Label => (text.strip_prefix('.')?, if parameter.explode { '.' } else { ',' }),
        Style::Matrix => return decode_matrix(parameter, shape, text),
        _ => (text, ','),
    };
    Some(split_value(shape, body, separator, parameter.explode))
}

/// `;name=v`, `;name=a,b` / `;name=a;name=b`, `;name=k,v` / `;k=v;k2=v2`.
fn decode_matrix(parameter: &Parameter, shape: &Shape, text: &str) -> Option<Json> {
    let pairs: Vec<(&str, &str)> = text
        .strip_prefix(';')?
        .split(';')
        .map(|pair| pair.split_once('=').unwrap_or((pair, "")))
        .collect();
    if shape.is_object() && parameter.explode {
        return Some(object_from(shape, pairs.into_iter()));
    }
    let values: Vec<&str> = pairs
        .iter()
        .filter(|(name, _)| *name == parameter.name)
        .map(|(_, value)| *value)
        .collect();
    if values.len() != pairs.len() || values.is_empty() {
        return None;
    }
    if shape.is_array() && parameter.explode {
        return Some(Json::Array(
            values.iter().map(|v| shape.item().coerce(v)).collect(),
        ));
    }
    if values.len() > 1 {
        return None;
    }
    Some(split_value(shape, values.first()?, ',', false))
}

/// A primitive, an array split on `separator`, or an object of `k,v,k,v` (or `k=v` pairs
/// when exploded).
pub(crate) fn split_value(shape: &Shape, text: &str, separator: char, explode: bool) -> Json {
    if shape.is_array() {
        if text.is_empty() {
            return Json::Array(Vec::new());
        }
        return Json::Array(
            text.split(separator)
                .map(|item| shape.item().coerce(item))
                .collect(),
        );
    }
    if shape.is_object() {
        if explode {
            return object_from(
                shape,
                text.split(separator)
                    .map(|pair| pair.split_once('=').unwrap_or((pair, ""))),
            );
        }
        let parts: Vec<&str> = text.split(separator).collect();
        return object_from(
            shape,
            parts
                .chunks(2)
                .map(|pair| (pair[0], pair.get(1).copied().unwrap_or(""))),
        );
    }
    shape.coerce(text)
}

/// An object from `(key, value)` pairs, each value read with its property's shape.
pub(crate) fn object_from<'a>(shape: &Shape, pairs: impl Iterator<Item = (&'a str, &'a str)>) -> Json {
    let mut object = Map::new();
    for (key, value) in pairs {
        object.insert(key.to_owned(), shape.property(key).coerce(value));
    }
    Json::Object(object)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::Location;

    fn param(style: Style, explode: bool) -> Parameter {
        Parameter {
            name: "id".into(),
            location: Location::Path,
            required: true,
            style,
            explode,
            schema: None,
            json: false,
        }
    }

    fn shape(kind: &str, item: &str) -> Shape {
        Shape {
            types: vec![kind.into()],
            items: Some(Box::new(Shape {
                types: vec![item.into()],
                ..Shape::default()
            })),
            properties: [(
                "n".to_owned(),
                Shape {
                    types: vec!["integer".into()],
                    ..Shape::default()
                },
            )]
            .into(),
            additional: true,
        }
    }

    #[test]
    fn styles_table() {
        let int = shape("integer", "integer");
        let array = shape("array", "integer");
        let object = shape("object", "integer");
        let cases = [
            (param(Style::Simple, false), &int, "5", Some(json!(5))),
            (param(Style::Simple, false), &array, "1,2", Some(json!([1, 2]))),
            (
                param(Style::Simple, false),
                &object,
                "n,3,x,y",
                Some(json!({"n": 3, "x": "y"})),
            ),
            (
                param(Style::Simple, true),
                &object,
                "n=3,x=y",
                Some(json!({"n": 3, "x": "y"})),
            ),
            (param(Style::Label, false), &array, ".1,2", Some(json!([1, 2]))),
            (param(Style::Label, true), &array, ".1.2", Some(json!([1, 2]))),
            (param(Style::Label, false), &int, "5", None),
            (param(Style::Matrix, false), &int, ";id=5", Some(json!(5))),
            (
                param(Style::Matrix, false),
                &array,
                ";id=1,2",
                Some(json!([1, 2])),
            ),
            (
                param(Style::Matrix, true),
                &array,
                ";id=1;id=2",
                Some(json!([1, 2])),
            ),
            (
                param(Style::Matrix, true),
                &object,
                ";n=1;x=y",
                Some(json!({"n": 1, "x": "y"})),
            ),
            (param(Style::Matrix, false), &int, ";other=5", None),
        ];
        for (parameter, shape, text, want) in cases {
            assert_eq!(
                decode_text(&parameter, shape, text),
                want,
                "{:?} {text}",
                parameter.style
            );
        }
    }
}
