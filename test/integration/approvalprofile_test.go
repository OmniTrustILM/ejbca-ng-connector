//go:build integration

package integration

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"testing"
)

const (
	approvalProfileName = "ILMOneApproval"
	approvalProfilesURL = "/ejbca/adminweb/approval/editapprovalprofiles.xhtml"
	// The certificate profile edit page lists every approval profile in its
	// approval selects.
	cpEditURL = "/ejbca/adminweb/ca/editcertificateprofiles/editcertificateprofile.xhtml?id=1"
	formName  = "editapprovalprofilesForm"

	manageRequestURL  = "/ejbca/ra/managerequest.xhtml"
	manageRequestForm = "manageRequestForm"
)

var (
	viewStatePattern      = regexp.MustCompile(`name="((?:jakarta|javax)\.faces\.ViewState)"[^>]*value="([^"]+)"`)
	titlePattern          = regexp.MustCompile(`<title>([^<]*)</title>`)
	globalMessagesPattern = regexp.MustCompile(`(?s)class="globalMessages">(.*?)</ul>`)
)

// createApprovalProfile adds an accumulative approval profile needing one
// approval through the admin web (no CLI or REST creates one in CE) and
// reads its id. It authenticates as approver-admin.
func (e *ejbcaEnv) createApprovalProfile(ctx context.Context) error {
	c, err := e.approverClient()
	if err != nil {
		return err
	}
	status, page, err := c.get(ctx, approvalProfilesURL)
	if err != nil {
		return err
	}
	vs := viewStatePattern.FindSubmatch(page)
	if status != http.StatusOK || vs == nil {
		return fmt.Errorf("approval profiles page: HTTP %d, title %q, no view state", status, pageTitle(page))
	}
	form := url.Values{
		formName: {formName},
		formName + ":approvalTable:approvalProfileName": {approvalProfileName},
		formName + ":approvalTable:addButton":           {"Add"},
		string(vs[1]):                                   {string(vs[2])},
	}
	if status, page, err = c.postForm(ctx, approvalProfilesURL, form.Encode()); err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("add approval profile: HTTP %d, title %q", status, pageTitle(page))
	}
	if status, page, err = c.get(ctx, cpEditURL); err != nil {
		return err
	}
	option := regexp.MustCompile(`<option value="(-?\d+)">` + approvalProfileName + `</option>`).FindSubmatch(page)
	if option == nil {
		return fmt.Errorf("approval profile %s not listed on the certificate profile page (HTTP %d, title %q): "+
			"the admin may lack authorization to the admin web", approvalProfileName, status, pageTitle(page))
	}
	e.ApprovalProfileID, err = strconv.Atoi(string(option[1]))
	return err
}

func pageTitle(page []byte) string {
	if m := titlePattern.FindSubmatch(page); m != nil {
		return string(m[1])
	}
	return ""
}

// approve approves the approval request id as approver-admin.
func (e *ejbcaEnv) approve(t *testing.T, requestID int) {
	t.Helper()
	e.processApproval(t, requestID, true)
}

// reject rejects the approval request id as approver-admin.
func (e *ejbcaEnv) reject(t *testing.T, requestID int) {
	t.Helper()
	e.processApproval(t, requestID, false)
}

// processApproval approves or rejects through REST Approval Management (9.4+),
// else through the RA web, the only other route EJBCA offers.
func (e *ejbcaEnv) processApproval(t *testing.T, requestID int, approve bool) {
	t.Helper()
	c, err := e.approverClient()
	if err != nil {
		t.Fatal(err)
	}
	if !e.RESTApproval {
		if err := processApprovalWeb(t.Context(), c, requestID, approve); err != nil {
			t.Fatal(err)
		}
		return
	}
	status, body, err := c.rest(t.Context(), http.MethodPost, fmt.Sprintf("/v1/approval/%d/process", requestID),
		map[string]any{"approve": approve, "comment": "integration test"})
	if err != nil {
		t.Fatal(err)
	}
	if status != http.StatusOK {
		t.Fatalf("process approval %d (approve=%t): HTTP %d %s", requestID, approve, status, body)
	}
}

// processApprovalWeb opens the request on the RA web and presses Approve or
// Reject. The page keeps the request in its view, so the post carries only
// the button and the view state.
func processApprovalWeb(ctx context.Context, c *rawClient, requestID int, approve bool) error {
	status, page, err := c.get(ctx, fmt.Sprintf("%s?id=%d", manageRequestURL, requestID))
	if err != nil {
		return err
	}
	vs := viewStatePattern.FindSubmatch(page)
	if status != http.StatusOK || vs == nil {
		return fmt.Errorf("RA web request %d: HTTP %d, title %q, no view state", requestID, status, pageTitle(page))
	}
	button, label := manageRequestForm+":commandReject", "Reject"
	if approve {
		button, label = manageRequestForm+":commandApprove", "Approve"
	}
	if !bytes.Contains(page, []byte(`name="`+button+`"`)) {
		return fmt.Errorf("RA web request %d (title %q) offers no %s button", requestID, pageTitle(page), label)
	}
	form := url.Values{
		manageRequestForm: {manageRequestForm},
		button:            {label},
		string(vs[1]):     {string(vs[2])},
	}
	if status, page, err = c.postForm(ctx, manageRequestURL, form.Encode()); err != nil {
		return err
	}
	if status != http.StatusOK || !bytes.Contains(page, []byte(`class="infoMessage"`)) {
		return fmt.Errorf("RA web %s request %d: HTTP %d, messages %q", label, requestID, status, globalMessages(page))
	}
	return nil
}

func globalMessages(page []byte) string {
	if m := globalMessagesPattern.FindSubmatch(page); m != nil {
		return string(m[1])
	}
	return ""
}
