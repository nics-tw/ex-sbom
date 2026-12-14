// Copyright (c) 2025 國家資通安全研究院-前瞻研究籌獲中心 National Institute of Cyber Security(RA)
// SPDX-License-Identifier: MIT
// Licensed under the MIT License. See LICENSE file in the project root for license information.

package msg

const (
	RespMsg    = "msg"
	RespErr    = "error"
	RespCode   = "code"
	RespParams = "params"
	RespData   = "data"

	ErrInvalidSBOM          = "Unknown SBOM, please check if the SBOM is valid"
	ErrSBOMNotFound         = "SBOM not found"
	ErrComponentNotFound    = "Component not found"
	ErrXMLNotSupport        = "XML-formatted SBOM is currently not supported"
	ErrInvalidJSON          = "Invalid JSON format"
	ErrFileTypeNotSupport   = "File type not supported"
	ErrFileTooLarge         = "Uploaded SBOM exceeds the maximum allowed size"
	ErrSBOMChecksumMismatch = "SBOM data does not match its checksum, please preview again"

	ErrBindingJSON      = "Error binding JSON"
	ErrParsingSPDX      = "Error parsing SPDX SBOM"
	ErrParsingCycloneDX = "Error parsing CycloneDX SBOM"

	ErrMissingParam     = "Missing required parameter: %s"
	ErrInvalidComponent = "Component or SBOM is not found"

	ErrDuplicateProjectName = "Project name already exists"
	ErrProjectNotFound      = "Project not found"

	CodeInvalidRequest       = "INVALID_REQUEST"
	CodeMissingParam         = "MISSING_PARAM"
	CodeFileTooLarge         = "FILE_TOO_LARGE"
	CodeXMLNotSupported      = "XML_NOT_SUPPORTED"
	CodeInvalidJSON          = "INVALID_JSON"
	CodeUnsupportedFileType  = "UNSUPPORTED_FILE_TYPE"
	CodeInvalidSBOM          = "INVALID_SBOM"
	CodeSPDXParseFailed      = "SPDX_PARSE_FAILED"
	CodeCycloneDXParseFailed = "CYCLONEDX_PARSE_FAILED"
	CodeScanFailed           = "SCAN_FAILED"
	CodeInvalidPreviewToken  = "INVALID_PREVIEW_TOKEN"
	CodeChecksumMismatch     = "CHECKSUM_MISMATCH"
	CodeProjectNotFound      = "PROJECT_NOT_FOUND"
	CodeProjectNameExists    = "PROJECT_NAME_EXISTS"
	CodeSBOMNotFound         = "SBOM_NOT_FOUND"
	CodeComponentNotFound    = "COMPONENT_NOT_FOUND"
	CodeVersionExists        = "VERSION_EXISTS"
	CodeDuplicateFile        = "DUPLICATE_FILE"
	CodeInternalError        = "INTERNAL_ERROR"
)
