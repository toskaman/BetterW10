use thiserror::Error;

const MAX_AST_DEPTH: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum MathError {
    #[error("empty expression")]
    Empty,
    #[error("unexpected character '{0}' at byte {1}")]
    UnexpectedChar(char, usize),
    #[error("invalid number at byte {0}")]
    InvalidNumber(usize),
    #[error("unexpected end of expression")]
    UnexpectedEof,
    #[error("expected ')'")]
    MissingClosingParen,
    #[error("unexpected trailing token at byte {0}")]
    TrailingToken(usize),
    #[error("division or modulo by zero")]
    DivisionByZero,
    #[error("expression nesting exceeds {MAX_AST_DEPTH} levels")]
    TooDeep,
    #[error("result is not finite")]
    NonFinite,
}

#[derive(Debug, Clone, PartialEq)]
pub struct MathEval {
    pub expression: String,
    pub value: f64,
    pub formatted: String,
    pub hex_preview: Option<String>,
}

/// Evaluates `= <expr>` launcher queries; returns `None` if query does not start with `=`.
pub fn evaluate_math_query(raw_query: &str) -> Option<Result<MathEval, MathError>> {
    let trimmed = raw_query.trim_start();
    let rest = trimmed.strip_prefix('=')?;
    Some(eval_expression(rest))
}

/// Evaluates an arithmetic expression supporting `+`, `-`, `*`, `/`, `%`, parentheses, and unary `+/-`.
pub fn eval_expression(expr: &str) -> Result<MathEval, MathError> {
    let tokens = tokenize(expr)?;
    if tokens.is_empty() {
        return Err(MathError::Empty);
    }

    let mut parser = Parser {
        tokens: &tokens,
        pos: 0,
    };
    let value = parser.parse_expr(0)?;
    if let Some(tok) = parser.peek() {
        return Err(MathError::TrailingToken(tok.offset));
    }
    if !value.is_finite() {
        return Err(MathError::NonFinite);
    }

    let normalized_val = if value == 0.0 { 0.0 } else { value };
    let formatted = format_number(normalized_val);
    let hex_preview = format_hex_preview(normalized_val);

    Ok(MathEval {
        expression: expr.trim().to_string(),
        value: normalized_val,
        formatted,
        hex_preview,
    })
}

fn format_number(value: f64) -> String {
    const MAX_EXACT_INT: f64 = 9_007_199_254_740_992.0; // 2^53
    if value.abs() < MAX_EXACT_INT && (value - value.round()).abs() < 1e-12 {
        let int_val = value.round() as i64;
        return int_val.to_string();
    }

    let s = format!("{value:.10}");
    let trimmed = s.trim_end_matches('0').trim_end_matches('.');
    if trimmed == "-0" || trimmed.is_empty() {
        "0".to_string()
    } else {
        trimmed.to_string()
    }
}

fn format_hex_preview(value: f64) -> Option<String> {
    const MAX_EXACT_INT: f64 = 9_007_199_254_740_992.0;
    if (0.0..MAX_EXACT_INT).contains(&value) && (value - value.round()).abs() < 1e-12 {
        let n = value.round() as u64;
        Some(format!("0x{n:X}"))
    } else {
        None
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum TokenKind {
    Number(f64),
    Plus,
    Minus,
    Star,
    Slash,
    Percent,
    LParen,
    RParen,
}

#[derive(Debug, Clone, Copy)]
struct Token {
    kind: TokenKind,
    offset: usize,
}

fn tokenize(input: &str) -> Result<Vec<Token>, MathError> {
    let bytes = input.as_bytes();
    let mut tokens = Vec::new();
    let mut i = 0usize;

    while i < bytes.len() {
        let ch = input[i..].chars().next().ok_or(MathError::UnexpectedEof)?;
        if ch.is_whitespace() {
            i += ch.len_utf8();
            continue;
        }

        let offset = i;
        let kind = match ch {
            '+' => {
                i += 1;
                TokenKind::Plus
            }
            '-' => {
                i += 1;
                TokenKind::Minus
            }
            '*' => {
                i += 1;
                TokenKind::Star
            }
            '/' => {
                i += 1;
                TokenKind::Slash
            }
            '%' => {
                i += 1;
                TokenKind::Percent
            }
            '(' => {
                i += 1;
                TokenKind::LParen
            }
            ')' => {
                i += 1;
                TokenKind::RParen
            }
            '0'..='9' | '.' => {
                let mut end = i;
                let mut seen_dot = false;
                let mut seen_digit = false;
                while end < bytes.len() {
                    let b = bytes[end];
                    if b.is_ascii_digit() {
                        seen_digit = true;
                        end += 1;
                    } else if b == b'_' && seen_digit {
                        end += 1;
                    } else if b == b'.' && !seen_dot {
                        seen_dot = true;
                        end += 1;
                    } else {
                        break;
                    }
                }
                if !seen_digit {
                    return Err(MathError::InvalidNumber(offset));
                }
                let raw_num = &input[i..end];
                let clean: String = raw_num.chars().filter(|&c| c != '_').collect();
                let parsed = clean
                    .parse::<f64>()
                    .map_err(|_| MathError::InvalidNumber(offset))?;
                if !parsed.is_finite() {
                    return Err(MathError::NonFinite);
                }
                i = end;
                TokenKind::Number(parsed)
            }
            other => return Err(MathError::UnexpectedChar(other, offset)),
        };

        tokens.push(Token { kind, offset });
    }

    Ok(tokens)
}

struct Parser<'a> {
    tokens: &'a [Token],
    pos: usize,
}

impl<'a> Parser<'a> {
    #[inline]
    fn peek(&self) -> Option<Token> {
        self.tokens.get(self.pos).copied()
    }

    #[inline]
    fn next(&mut self) -> Option<Token> {
        let tok = self.peek()?;
        self.pos += 1;
        Some(tok)
    }

    fn parse_expr(&mut self, depth: usize) -> Result<f64, MathError> {
        if depth > MAX_AST_DEPTH {
            return Err(MathError::TooDeep);
        }
        let mut lhs = self.parse_term(depth + 1)?;
        while let Some(tok) = self.peek() {
            match tok.kind {
                TokenKind::Plus => {
                    self.next();
                    lhs += self.parse_term(depth + 1)?;
                }
                TokenKind::Minus => {
                    self.next();
                    lhs -= self.parse_term(depth + 1)?;
                }
                _ => break,
            }
        }
        Ok(lhs)
    }

    fn parse_term(&mut self, depth: usize) -> Result<f64, MathError> {
        if depth > MAX_AST_DEPTH {
            return Err(MathError::TooDeep);
        }
        let mut lhs = self.parse_unary(depth + 1)?;
        while let Some(tok) = self.peek() {
            match tok.kind {
                TokenKind::Star => {
                    self.next();
                    lhs *= self.parse_unary(depth + 1)?;
                }
                TokenKind::Slash => {
                    self.next();
                    let rhs = self.parse_unary(depth + 1)?;
                    if rhs == 0.0 {
                        return Err(MathError::DivisionByZero);
                    }
                    lhs /= rhs;
                }
                TokenKind::Percent => {
                    self.next();
                    let rhs = self.parse_unary(depth + 1)?;
                    if rhs == 0.0 {
                        return Err(MathError::DivisionByZero);
                    }
                    lhs %= rhs;
                }
                _ => break,
            }
        }
        Ok(lhs)
    }

    fn parse_unary(&mut self, depth: usize) -> Result<f64, MathError> {
        if depth > MAX_AST_DEPTH {
            return Err(MathError::TooDeep);
        }
        match self.peek().map(|t| t.kind) {
            Some(TokenKind::Plus) => {
                self.next();
                self.parse_unary(depth + 1)
            }
            Some(TokenKind::Minus) => {
                self.next();
                Ok(-self.parse_unary(depth + 1)?)
            }
            _ => self.parse_primary(depth + 1),
        }
    }

    fn parse_primary(&mut self, depth: usize) -> Result<f64, MathError> {
        if depth > MAX_AST_DEPTH {
            return Err(MathError::TooDeep);
        }
        let tok = self.next().ok_or(MathError::UnexpectedEof)?;
        match tok.kind {
            TokenKind::Number(n) => Ok(n),
            TokenKind::LParen => {
                let inner = self.parse_expr(depth + 1)?;
                match self.next().map(|t| t.kind) {
                    Some(TokenKind::RParen) => Ok(inner),
                    _ => Err(MathError::MissingClosingParen),
                }
            }
            _ => Err(MathError::TrailingToken(tok.offset)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evaluates_precedence_and_parentheses() {
        let res = evaluate_math_query("= 128 * 1024 + 512")
            .expect("must detect math query")
            .expect("valid expression");
        assert_eq!(res.formatted, "131584");
        assert_eq!(res.hex_preview.as_deref(), Some("0x20200"));

        let paren = eval_expression("(10 + 5) * 2 - 3 % 2").expect("paren expr");
        assert_eq!(paren.formatted, "29");
    }

    #[test]
    fn evaluates_unary_and_decimals() {
        let res = eval_expression("-3.5 * (2 + 4)").expect("unary decimal");
        assert_eq!(res.formatted, "-21");

        let frac = eval_expression("7 / 2").expect("division");
        assert_eq!(frac.formatted, "3.5");
        assert_eq!(frac.hex_preview, None);
    }

    #[test]
    fn rejects_invalid_math_and_deep_nesting() {
        assert!(evaluate_math_query("cargo.toml").is_none());
        assert_eq!(eval_expression("1 / 0"), Err(MathError::DivisionByZero));
        assert_eq!(eval_expression("10 % 0"), Err(MathError::DivisionByZero));
        assert_eq!(eval_expression(""), Err(MathError::Empty));
        assert_eq!(eval_expression("(1 + 2"), Err(MathError::MissingClosingParen));

        let deep = format!("{}1{}", "(".repeat(80), ")".repeat(80));
        assert_eq!(eval_expression(&deep), Err(MathError::TooDeep));
    }
}
