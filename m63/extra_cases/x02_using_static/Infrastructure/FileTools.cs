using System.IO;

namespace Shop.Infrastructure;

public static class FileTools
{
    public static string LoadUserFile(string name)
    {
        var full = Path.Combine("/srv/uploads", name);
        return File.ReadAllText(full); // EXPECT: PATH_TRAVERSAL
    }
}
