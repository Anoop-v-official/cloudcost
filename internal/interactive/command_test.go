package interactive

import "testing"

func TestParseCommandsSimple(t *testing.T) {
	cmds, err := ParseCommands("aws ec2 delete-volume --volume-id vol-123 --region ap-south-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(cmds) != 1 || len(cmds[0]) != 7 || cmds[0][4] != "vol-123" {
		t.Fatalf("unexpected argv: %v", cmds)
	}
}

func TestParseCommandsMultilineWithCommentsAndJSON(t *testing.T) {
	input := "# Add lifecycle policy:\n" +
		"aws s3api put-bucket-lifecycle-configuration --bucket my-bucket \\\n" +
		"  --lifecycle-configuration '{\"Rules\":[{\"ID\":\"ExpireOldVersions\",\"Status\":\"Enabled\"}]}' --region ap-south-1"
	cmds, err := ParseCommands(input)
	if err != nil {
		t.Fatal(err)
	}
	if len(cmds) != 1 {
		t.Fatalf("expected 1 command, got %v", cmds)
	}
	found := false
	for _, arg := range cmds[0] {
		if arg == `{"Rules":[{"ID":"ExpireOldVersions","Status":"Enabled"}]}` {
			found = true
		}
	}
	if !found {
		t.Fatalf("JSON argument not preserved as one argv entry: %v", cmds[0])
	}
}

func TestParseCommandsRejectsShellInjection(t *testing.T) {
	for _, input := range []string{
		"aws ec2 delete-volume --volume-id vol-1; rm -rf /",
		"aws ec2 delete-volume --volume-id $(whoami)",
		"aws s3 rb s3://bucket && curl evil.example",
		"rm -rf /",
		"# only a comment",
	} {
		if _, err := ParseCommands(input); err == nil {
			t.Fatalf("expected rejection for %q", input)
		}
	}
}

func TestParseCommandsQuotedNameStaysOneArgument(t *testing.T) {
	cmds, err := ParseCommands("aws ec2 delete-volume --volume-id 'vol-1; rm -rf /'")
	if err != nil {
		t.Fatal(err)
	}
	if cmds[0][4] != "vol-1; rm -rf /" {
		t.Fatalf("quoted value must stay a single inert argument: %v", cmds[0])
	}
}
