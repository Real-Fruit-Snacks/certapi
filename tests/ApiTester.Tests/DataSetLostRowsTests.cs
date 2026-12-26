using System.IO;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>A data file whose rows cannot all be read is an error: run did fewer requests than the file has
/// rows and passed.</summary>
public class DataSetLostRowsTests
{
    [Theory]
    [InlineData("id,name\n1,\"x\n2,y\n3,z\n", 2)]
    [InlineData("id,name\r\n1,a\r\n2,\"x\r\n3,z\r\n", 3)]
    [InlineData("id,name\r1,a\r2,\"x\r3,z\r", 3)]
    [InlineData("id,name\n1,\"two\nlines\"\n2,\"x", 4)]
    [InlineData("id,name\n1,\"say \"\"hi\"\"\n2,y\n", 2)]
    [InlineData("\"id,name\n1,x\n", 1)]
    [InlineData("id,name\n1,\"", 2)]
    public void A_quote_that_is_never_closed_is_an_error_with_its_line(string csv, int line) =>
        Assert.Equal($"The quote (\") opened on line {line} is never closed.", Assert.Throws<InvalidDataException>(() => DataSet.ParseCsv(csv)).Message);

    [Theory]
    [InlineData("id,name\n1,\"x\"\n2,\"a\nb\"\n3,5\" screen\n", 3)]
    [InlineData("id,name\n1,\"\"\n2,\"\"\"\"\n", 2)]
    [InlineData("id,name\n1, \"x,y\"\n2,\"last\"", 2)]
    public void Quotes_that_are_closed_or_part_of_a_value_are_not(string csv, int rows) => Assert.Equal(rows, DataSet.ParseCsv(csv).Count);

    [Theory]
    [InlineData("""[{"id":"1"},2,"3"]""", 2)]
    [InlineData("""[null,{"id":"1"}]""", 1)]
    [InlineData("""[{"id":"1"},{"id":"2"},[]]""", 3)]
    public void An_item_that_is_not_an_object_is_an_error_with_its_place(string json, int item) =>
        Assert.Equal($"Item {item} of the JSON list is not an object with the variables of a row.",
            Assert.Throws<InvalidDataException>(() => DataSet.ParseJson(json)).Message);

    [Theory]
    [InlineData("""{"rows":[{"id":"1"}]}""")]
    [InlineData("null")]
    public void A_file_that_is_not_a_list_is_an_error(string json) =>
        Assert.Contains("must be a list of objects", Assert.Throws<InvalidDataException>(() => DataSet.ParseJson(json)).Message);
}
