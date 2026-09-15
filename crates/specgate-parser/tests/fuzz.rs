use specgate_parser::SpecParser;

#[test]
fn fuzz_malformed_yaml_never_panics() {
    let big = "a: ".repeat(10_000);
    let inputs = vec![
        "",
        "::: [[[ {{{",
        "version: \"1\"\nspec: [unclosed",
        "version: 1\nspec:\n  id: [1, 2,\n",
        big.as_str(),
        "version: \"1\"\nrequirements: [{id: x, type: [bad]}]",
        "\u{feff}version: \"1\"\nspec:\n  id: x\n  version: \"1\"\n",
    ];
    for input in inputs {
        let _ = SpecParser::parse_yaml(input);
    }
}

#[test]
fn fuzz_malformed_json_never_panics() {
    let big = "[".repeat(5_000);
    let inputs = vec![
        "",
        "{",
        "{\"version\": ",
        big.as_str(),
        "{\"version\":\"1\",\"spec\":{\"id\":\"x\",\"version\":\"1\"},\"requirements\":[}",
    ];
    for input in inputs {
        let _ = SpecParser::parse_json(input);
    }
}

#[test]
fn fuzz_expression_syntax_never_panics() {
    let open = "(".repeat(2_000);
    let close = ")".repeat(2_000);
    let inputs = vec![
        "",
        "(",
        "((((((",
        open.as_str(),
        close.as_str(),
        "amount >>> 0 === ;; --",
        "' OR '1'='1",
        "../../etc/passwd",
        "len(password) >= 8 && true",
    ];
    for expr in inputs {
        let _ = SpecParser::validate_expression_syntax("fuzz", expr);
    }
}
